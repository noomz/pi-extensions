/**
 * SMT-LIB2 encoding of matches() (src/rules.ts) for the Z3 oracle in
 * test/z3.test.ts. Design and bounds: src/rules-z3.md.
 *
 * A call is abstracted to the features matches() reads. Facts that come from
 * the effect table (net, privileged, onceOnly, protected writes, remote
 * read-only, dynamic, ambiguous subcommand) are free booleans, so a check
 * holds for every combination of them, including ones no parsed command has.
 * Remote read-only is constrained only by what remoteReadonly() guarantees.
 */
import { ambiguousSubcommand, flagsOf, pathArgs, positional, READONLY_SHAPE, readTargets, tagsOf, writeTargets, type Env } from "../../src/effects.ts";
import { neverListEntry } from "../../src/box/policy.ts";
import { gateOf } from "../../src/gate.ts";
import { protectedWrite } from "../../src/harddeny.ts";
import { projectFileReview } from "../../src/trusted-dirs.ts";
import { DYN } from "../../src/parse.ts";
import { REMOTE_ENV, remoteReadonly } from "../../src/remote.ts";
import type { Rule, Subject } from "../../src/rules.ts";

export interface Bounds {
	/** Positional args the call may have. */
	pos: number;
	flags: number;
	touched: number;
}

/** A concrete call reduced to the encoded features. */
export interface Features {
	tool: "bash" | "edit" | "write";
	host?: string;
	program: string;
	pos: string[];
	flags: string[];
	cwd: string | null;
	touched: (string | null)[];
	dynamic: boolean;
	ambiguous: boolean;
	net: boolean;
	privileged: boolean;
	onceOnly: boolean;
	protW: boolean;
	remoteRO: boolean;
	path: string;
	pathProt: boolean;
	/** SPEC-boundary I.never, V37 (T21, T22): an edit or write of a never-list entry, never written or never read (neverListEntry in src/box/policy.ts). */
	neverW: boolean;
}

const TOOL = { bash: 0, edit: 1, write: 2 } as const;
export const BOOL_VARS = ["dynamic", "ambiguous", "net", "privileged", "onceOnly", "protW", "remoteRO", "pathProt", "neverW"] as const;

/** SMT-LIB string literal: quotes doubled, the backslash and everything outside printable ASCII as \u{..}. */
export function lit(s: string): string {
	let out = "";
	for (const ch of s) {
		const code = ch.codePointAt(0) as number;
		if (ch === '"') out += '""';
		else if (code < 0x20 || code > 0x7e || ch === "\\") out += "\\u{" + code.toString(16) + "}";
		else out += ch;
	}
	return '"' + out + '"';
}

const and = (xs: string[]) => (xs.length === 0 ? "true" : xs.length === 1 ? xs[0] : "(and " + xs.join(" ") + ")");
const or = (xs: string[]) => (xs.length === 0 ? "false" : xs.length === 1 ? xs[0] : "(or " + xs.join(" ") + ")");
const range = (n: number) => Array.from({ length: n }, (_, i) => i);

const NOT_SLASH = '(re.inter re.allchar (re.comp (str.to_re "/")))';

/** globRe() semantics: a star or ? stays inside one segment, a double star crosses segments, a trailing slash plus double star also matches the directory. */
export function globRegex(glob: string): string {
	const parts: string[] = [];
	let buf = "";
	const flush = () => {
		if (buf) parts.push("(str.to_re " + lit(buf) + ")");
		buf = "";
	};
	for (let i = 0; i < glob.length; i++) {
		const ch = glob[i];
		if (ch === "*" && glob[i + 1] === "*") {
			if (glob[i + 2] === undefined && buf.endsWith("/")) {
				buf = buf.slice(0, -1);
				flush();
				parts.push('(re.opt (re.++ (str.to_re "/") (re.* re.allchar)))');
			} else {
				flush();
				parts.push("(re.* re.allchar)");
			}
			i++;
		} else if (ch === "*") {
			flush();
			parts.push("(re.* " + NOT_SLASH + ")");
		} else if (ch === "?") {
			flush();
			parts.push(NOT_SLASH);
		} else buf += ch;
	}
	flush();
	if (parts.length === 0) return '(str.to_re "")';
	return parts.length === 1 ? parts[0] : "(re.++ " + parts.join(" ") + ")";
}

const LONG = /^--[^-=]/;
const SHORT = /^-[a-zA-Z0-9]$/;

/** flagHits() restated: a long option is hit by a prefix of three or more characters, a short one by a cluster holding its letter. */
function hitsRef(v: string, d: string): boolean {
	if (LONG.test(d)) return v.length > 2 && v.startsWith("--") && d.startsWith(v);
	if (SHORT.test(d)) return v.length > 1 && v[0] === "-" && v[1] !== "-" && v.includes(d[1]);
	return false;
}

/**
 * One representative per class of flags the rules can tell apart: each literal
 * flag they name, a short cluster per subset of their denied letters (padded
 * with a letter no rule uses), each proper prefix of a denied long flag, and
 * one long flag that hits nothing. The rules compare a flag only by equality
 * with their literals and by flagHits, which depends on which denied letters a
 * cluster holds and which denied long flags a long flag is a prefix of, so
 * every flag behaves like one of these under both rules.
 */
export function flagUniverse(rules: Rule[]): string[] {
	const literals = new Set(rules.flatMap((r) => [...(r.flags?.allow ?? []), ...(r.flags?.deny ?? [])]));
	const denied = [...new Set(rules.flatMap((r) => (r.flags?.deny ?? []).filter((d) => SHORT.test(d)).map((d) => d[1])))];
	const used = new Set([...literals].join(""));
	const pad = [..."QZYXWVUTSPKJHGB"].find((ch) => !used.has(ch) && !used.has(ch.toLowerCase())) ?? "Q";
	const reps = new Set(literals);
	for (let mask = 0; mask < 1 << denied.length; mask++) reps.add("-" + denied.filter((_, i) => mask & (1 << i)).join("") + pad + pad);
	for (const d of rules.flatMap((r) => r.flags?.deny ?? []).filter((d) => LONG.test(d))) for (let n = 3; n < d.length; n++) reps.add(d.slice(0, n));
	reps.add("--x9");
	return [...reps];
}

export class Encoding {
	/**
	 * With a flag universe, every flag variable takes one of its values and
	 * denyCovers becomes a list of the covered ones. Z3's string solver answers
	 * unknown when free flag strings meet the combined-flag regex.
	 */
	constructor(
		readonly b: Bounds,
		readonly flags?: string[],
	) {}

	/** Declarations and range constraints for one abstract call. */
	declarations(): string {
		const { b } = this;
		return [
			"(declare-const tool Int)",
			"(declare-const hasHost Bool)",
			"(declare-const host String)",
			"(declare-const program String)",
			"(declare-const plen Int)",
			"(declare-const flen Int)",
			"(declare-const tlen Int)",
			"(declare-const tNull Bool)",
			"(declare-const cwdNull Bool)",
			"(declare-const cwd String)",
			"(declare-const path String)",
			...BOOL_VARS.map((v) => "(declare-const " + v + " Bool)"),
			...range(b.pos).map((i) => "(declare-const p" + i + " String)"),
			...range(b.flags).map((i) => "(declare-const f" + i + " String)"),
			...range(b.touched).map((i) => "(declare-const t" + i + " String)"),
			"(assert (and (<= 0 tool 2) (<= 0 plen " + b.pos + ") (<= 0 flen " + b.flags + ") (<= 0 tlen " + b.touched + ")))",
		].join("\n");
	}

	/** Variable names for (get-value ...). */
	vars(): string[] {
		const { b } = this;
		return ["tool", "hasHost", "host", "program", "plen", "flen", "tlen", "tNull", "cwdNull", "cwd", "path", ...BOOL_VARS, ...range(b.pos).map((i) => "p" + i), ...range(b.flags).map((i) => "f" + i), ...range(b.touched).map((i) => "t" + i)];
	}

	private posIs(i: number, v: string, dynOk: boolean): string {
		const eq = "(= p" + i + " " + lit(v) + ")";
		return and(["(> plen " + i + ")", dynOk ? or([eq, "(= p" + i + " " + lit(DYN) + ")"]) : eq]);
	}

	private posIncludes(v: string): string {
		return or(range(this.b.pos).map((i) => "(and (> plen " + i + ") (= p" + i + " " + lit(v) + "))"));
	}

	private everyFlag(pred: (f: string) => string): string {
		return and(range(this.b.flags).map((k) => "(=> (> flen " + k + ") " + pred("f" + k) + ")"));
	}

	/** flagHits() beyond equality: a cluster holding a denied letter, or a prefix of a denied long flag. */
	private denyCovers(deny: string[], f: string): string {
		if (this.flags) return or(this.flags.filter((v) => deny.some((d) => hitsRef(v, d))).map((v) => "(= " + f + " " + lit(v) + ")"));
		const short = '(and (str.prefixof "-" ' + f + ') (not (str.prefixof "--" ' + f + ")))";
		const long = '(and (str.prefixof "--" ' + f + ") (> (str.len " + f + ") 2))";
		return or(
			deny.flatMap((d) =>
				SHORT.test(d) ? ["(and " + short + " (str.contains " + f + " " + lit(d[1]) + "))"] : LONG.test(d) ? ["(and " + long + " (str.prefixof " + f + " " + lit(d) + "))"] : [],
			),
		);
	}

	/** matches(rule, call) as an SMT boolean, branch for branch. */
	matches(r: Rule): string {
		const p = this.parts(r);
		return and([p.tool, "(ite (= tool 0) " + and(p.bash) + " " + and(p.file) + ")"]);
	}

	/**
	 * Not matches(rule, call), as alternatives whose disjunction is the negation.
	 * One small query per alternative keeps Z3's string solver out of a large
	 * negated conjunction of regex memberships, which it answers with unknown.
	 */
	negation(r: Rule): string[] {
		const p = this.parts(r);
		return [
			"(not " + p.tool + ")",
			...p.bash.map((c) => "(and (= tool 0) (not " + c + "))"),
			...p.file.map((c) => "(and (not (= tool 0)) (not " + c + "))"),
		];
	}

	/** The conjuncts of matches(): the tool test, then the bash branch and the edit/write branch. */
	parts(r: Rule): { tool: string; bash: string[]; file: string[] } {
		const strict = r.effect === "allow";
		const toolOk = r.tool === "*" ? "true" : "(= tool " + TOOL[r.tool] + ")";
		const file =
			r.readonly || r.program || r.argv
				? ["false"]
				: [strict ? "(not pathProt)" : "true", strict ? "(not neverW)" : "true", r.pathGlob === undefined ? "true" : "(str.in_re path " + globRegex(r.pathGlob) + ")"];
		const hostOk = r.host === undefined ? (strict ? "(not hasHost)" : "true") : "(and hasHost (= host " + lit(r.host) + "))";
		const bash = r.readonly ? (strict ? [hostOk, "hasHost", "remoteRO", ...this.readonlyCall()] : ["false"]) : this.bashBranch(r, strict, hostOk);
		return { tool: toolOk, bash, file };
	}

	/** What remoteReadonly() implies about a call: READONLY_SHAPE, no unresolved positional, no ambiguous subcommand, no network. */
	private readonlyCall(): string[] {
		const { anyArgs, firstWord, only, none } = READONLY_SHAPE;
		const isProgram = (ps: Iterable<string>) => or([...ps].map((p) => "(= program " + lit(p) + ")"));
		const firstIn = (ws: string[]) => and(["(> plen 0)", or(ws.map((w) => "(= p0 " + lit(w) + ")"))]);
		const shape = or([
			isProgram(anyArgs),
			...[...firstWord].map(([p, ws]) => and([isProgram([p]), firstIn(ws)])),
			...[...only].map(([p, ws]) => and([isProgram([p]), "(= plen 1)", firstIn(ws)])),
			and([isProgram(none), "(= plen 0)"]),
		]);
		const noDyn = and(range(this.b.pos).map((i) => "(=> (> plen " + i + ") (not (= p" + i + " " + lit(DYN) + ")))"));
		return ["(not ambiguous)", "(not net)", noDyn, shape];
	}

	private bashBranch(r: Rule, strict: boolean, hostOk: string): string[] {
		const argv = r.argv ?? [];
		const progOk = r.program === undefined ? "true" : "(= program " + lit(r.program) + ")";
		if (!strict) {
			const amb = argv.length === 0 ? "true" : or([this.posIncludes(argv[0]), this.posIncludes(DYN)]);
			const prefix = and(argv.map((v, i) => this.posIs(i, v, true)));
			return [hostOk, progOk, "(ite ambiguous " + amb + " " + prefix + ")"];
		}
		const conj = [hostOk, "(not dynamic)", "(not onceOnly)", progOk];
		if (argv.length > 0) conj.push("(not ambiguous)");
		conj.push(...argv.map((v, i) => this.posIs(i, v, false)));
		if (!r.extraArgs) {
			const allowed = r.flags?.allow ?? [];
			conj.push("(= plen " + argv.length + ")");
			conj.push(this.everyFlag((f) => or(allowed.map((a) => "(= " + f + " " + lit(a) + ")"))));
		} else {
			const allow = r.flags?.allow;
			const deny = r.flags?.deny;
			if (allow) conj.push(this.everyFlag((f) => or(allow.map((a) => "(= " + f + " " + lit(a) + ")"))));
			if (deny) conj.push(this.everyFlag((f) => "(not " + or([...deny.map((d) => "(= " + f + " " + lit(d) + ")"), this.denyCovers(deny, f)]) + ")"));
		}
		if (r.pathGlob !== undefined) {
			const re = globRegex(r.pathGlob);
			conj.push("(not cwdNull)", "(str.in_re cwd " + re + ")", "(not tNull)");
			conj.push(...range(this.b.touched).map((k) => "(=> (> tlen " + k + ") (str.in_re t" + k + " " + re + "))"));
		}
		if (!r.net) conj.push("(not net)");
		conj.push("(not privileged)", "(not protW)");
		const refspec = or(range(this.b.pos).map((i) => '(and (> plen ' + i + ') (or (str.prefixof "+" p' + i + ') (str.prefixof ":" p' + i + ")))"));
		conj.push('(not (and (= program "git") ' + this.posIncludes("push") + " " + refspec + "))");
		return conj;
	}

	/** Each flag variable takes a value of the universe (true without one). */
	flagDomain(): string {
		const u = this.flags;
		if (!u) return "true";
		return and(range(this.b.flags).map((k) => or(u.map((v) => "(= f" + k + " " + lit(v) + ")"))));
	}

	/** Pin every call variable to a concrete call's features. */
	pin(f: Features): string {
		const touched = f.touched.filter((t): t is string => t !== null);
		const xs = [
			"(= tool " + TOOL[f.tool] + ")",
			f.host === undefined ? "(not hasHost)" : "(and hasHost (= host " + lit(f.host) + "))",
			"(= program " + lit(f.program) + ")",
			"(= plen " + f.pos.length + ")",
			...f.pos.map((v, i) => "(= p" + i + " " + lit(v) + ")"),
			"(= flen " + f.flags.length + ")",
			...f.flags.map((v, i) => "(= f" + i + " " + lit(v) + ")"),
			f.cwd === null ? "cwdNull" : "(and (not cwdNull) (= cwd " + lit(f.cwd) + "))",
			f.touched.some((t) => t === null) ? "tNull" : "(not tNull)",
			"(= tlen " + touched.length + ")",
			...touched.map((v, i) => "(= t" + i + " " + lit(v) + ")"),
			"(= path " + lit(f.path) + ")",
		];
		for (const k of BOOL_VARS) xs.push(f[k] ? k : "(not " + k + ")");
		return and(xs);
	}
}

/** What matches() reads from a subject, computed with the guard's own effect table. */
export function features(s: Subject, env: Env): Features {
	const none = { host: undefined, program: "", pos: [], flags: [], cwd: null, touched: [], dynamic: false, ambiguous: false, net: false, privileged: false, onceOnly: false, protW: false, remoteRO: false };
	if (s.tool !== "bash") return { ...none, tool: s.tool, path: s.path, pathProt: !!(protectedWrite(s.path, env) || projectFileReview(s.path, env)), neverW: neverListEntry(s.path, env) !== undefined };
	const c = s.cmd;
	const e = s.host !== undefined ? REMOTE_ENV : env;
	const tags = tagsOf(c, e);
	const writes = writeTargets(c, e);
	const reads = readTargets(c);
	return {
		tool: "bash",
		host: s.host,
		program: c.program,
		pos: positional(c),
		flags: flagsOf(c),
		cwd: c.cwd,
		touched: [...pathArgs(c, e), ...reads, ...writes],
		dynamic: c.dynamic || reads.includes(null),
		ambiguous: ambiguousSubcommand(c),
		net: tags.has("net"),
		privileged: tags.has("privileged"),
		onceOnly: !gateOf(s, [], env).rememberable.ok,
		protW: writes.some((p) => p !== null && !!protectedWrite(p, e)),
		remoteRO: s.host !== undefined && remoteReadonly(c),
		path: "",
		pathProt: false,
		neverW: false,
	};
}

/**
 * SPEC-boundary V34 (T22): route.ts bashRoute in SMT-LIB2, standalone (Encoding.parts encodes rule matching only). The
 * verdict is an Int (0 allow, 1 ask, 2 deny) and route an Int (ROUTES). outside is features()'s net (the net tag) or
 * remote (another machine), or the facts outsideReason reads beyond them (a host-only program, a push or publish tag).
 */
export const ROUTES = ["box", "card", "block", "legacy"] as const;
export const ROUTE_VARS = ["monitorStage", "classifierAsk", "forcedAsk", "hasUI", "approved", "net", "remote", "hostOnly", "publish", "walled", "seatbelt", "paused", "configured", "enabled", "job"] as const;
export const ROUTE_SMT =
	"(declare-const verdict Int)" +
	ROUTE_VARS.map((v) => `(declare-const ${v} Bool)`).join("") +
	"(assert (and (>= verdict 0) (<= verdict 2)))" +
	"(define-fun outside () Bool (or net remote hostOnly publish))" +
	// T24 (I.job, review G1 F2): a job's call that could not run in the box is blocked, before every other branch.
	"(define-fun route () Int (ite (and job (or (not seatbelt) paused (not configured) (not enabled) (not hasUI) outside walled)) 2" +
	" (ite (or (not seatbelt) paused (not configured) (not enabled)) 3" +
	" (ite (= verdict 2) (ite (and monitorStage hasUI) (ite (and approved (not outside) (not walled)) 0 1) 2)" +
	" (ite (or outside walled) 3 (ite (= verdict 0) 0 (ite (or forcedAsk (not classifierAsk)) (ite approved 0 1) 0)))))))";

/**
 * SPEC-boundary I.wall, V32 (T22): box/walls.ts askFromFacts as SMT, standalone (not in Encoding.parts(), which encodes
 * rule matching only; G11). ask: 0 told, 1 protected once only, 2 protected, 3 one folder offered, 4 two.
 */
export const WALL_VARS = ["attributed", "write", "absolute", "ungrantable", "inFolder", "already", "gitControl", "protectedName", "holderOk", "widerOk"] as const;
export const WALL_SMT =
	WALL_VARS.map((v) => `(declare-const ${v} Bool)`).join("") +
	"(define-fun ask () Int (ite (or (not attributed) (not write) (not absolute) ungrantable) 0 (ite inFolder (ite already 0 (ite gitControl 1 (ite protectedName 2 0))) (ite (not holderOk) 0 (ite widerOk 4 3)))))";

/**
 * SPEC-boundary V37 (T22): a target t whose folder o (t = o/n, or t = o/sub/n with di = 1) is at or above a never entry,
 * while t itself is under none: the folders a card could wrongly offer. With di = 1 the holder o/sub holds no entry, so
 * the card offers it and the check reaches the wider offer o (Gemini review of P1.3, finding 17: with di = 0 alone every
 * holder holds an entry, every witness is told, and no offer was ever checked). entries: absolute paths.
 */
export function wallOfferSmt(entries: readonly string[]): { smt: string; target: (oi: number, ni: number, di?: number) => string } {
	// o ranges over every entry and every folder above one, n over a few names, both as indexes (the string theory's
	// prefix search did not finish); the prefix relation of folders and entries is the data the solver searches.
	const dirs = [...new Set(entries.flatMap((e) => e.split("/").slice(1).map((_, i, parts) => `/${parts.slice(0, i + 1).join("/")}`)))];
	const names = ["x", "Makefile", ".git", "config.json", "settings.json"];
	const target = (oi: number, ni: number, di = 0) => (di ? `${dirs[oi]}/pg-sub/${names[ni]}` : `${dirs[oi]}/${names[ni]}`);
	const atOrUnder = (p: string, d: string) => p === d || p.startsWith(`${d}/`);
	const holds = dirs.map((d, i) => (entries.some((e) => atOrUnder(e, d)) ? i : -1)).filter((i) => i >= 0);
	const under: string[] = [];
	for (const [oi] of dirs.entries()) for (const [ni] of names.entries()) for (const di of [0, 1]) if (entries.some((e) => atOrUnder(target(oi, ni, di), e))) under.push(`(and (= oi ${oi}) (= ni ${ni}) (= di ${di}))`);
	return {
		smt:
			`(declare-const oi Int)(declare-const ni Int)(declare-const di Int)(assert (and (>= oi 0) (< oi ${dirs.length}) (>= ni 0) (< ni ${names.length}) (>= di 0) (<= di 1)))` +
			`(assert (or ${holds.map((i) => `(= oi ${i})`).join(" ")}))(assert (not (or false ${under.join(" ")})))`,
		target,
	};
}

/** SPEC-boundary V33 (T22): walls.ts stillAsked over one key's session state. */
export const STILL_SMT = "(declare-const answered Bool)(declare-const refused Bool)(declare-const once Bool)(define-fun asked () Bool (and (not answered) (not refused)))";

/**
 * SPEC-boundary I.door, V19 (T23): door/verdict.ts doorFromFacts as SMT, standalone (not in Encoding.parts()). door: 0
 * refuse, 1 card, 2 run. The program class (refusedName, refusedReal, boxWritable), the argument class (badArg) and the
 * answer (answered, marked) are free booleans. P2.3: overBudget (I.budget) and ownPane (herdr into pi's own pane) refuse.
 */
export const DOOR_VARS = ["member", "hardDenied", "denyRule", "refusedName", "found", "refusedReal", "boxWritable", "badArg", "serviceStart", "overBudget", "ownPane", "served", "refusedKey", "plain", "marked", "answered"] as const;
export const DOOR_SMT =
	DOOR_VARS.map((v) => `(declare-const ${v} Bool)`).join("") +
	"(define-fun door () Int (ite (or (not member) hardDenied denyRule refusedName (not found) refusedReal boxWritable badArg serviceStart overBudget ownPane (not served) refusedKey) 0 (ite (or marked plain (not answered)) 1 2)))";

/**
 * SPEC-boundary I.job, I.keep, V23 (T24 P3.2): door/job.ts doorJobFromFacts as SMT on top of DOOR_SMT. doorJob: 0 refuse, 1
 * card (no run exists). tartOk stands for TART_RUN_JOB.
 */
export const DOOR_JOB_VARS = ["inFlight", "setid", "selfSandbox", "tartRun", "tartOk", "refusedJob", "jobsReady", "hasUI"] as const;
export const DOOR_JOB_SMT =
	DOOR_SMT +
	DOOR_JOB_VARS.map((v) => `(declare-const ${v} Bool)`).join("") +
	"(define-fun doorJob () Int (ite (or (not inFlight) (not member) (= door 0) setid selfSandbox (and tartRun (not tartOk)) (not plain) refusedJob (not jobsReady) (not hasUI)) 0 1))";

/**
 * SPEC-boundary I.door, V20, V32 (T23 P2.4): box/sockets.ts socketFromFacts and socketAllowFromFacts as SMT, standalone (not
 * in Encoding.parts()). ask: 0 none, 1 told, 2 card; offerSession: the card offers This session; allow: the profile allows it.
 */
export const SOCKET_VARS = ["socket", "attributed", "doorOnly", "dialer", "answered", "doorAnswer"] as const;
export const SOCKET_SMT =
	SOCKET_VARS.map((v) => `(declare-const ${v} Bool)`).join("") +
	"(define-fun ask () Int (ite (not socket) 0 (ite (not attributed) 1 2)))" +
	"(define-fun offerSession () Bool (and (= ask 2) (not doorOnly)))" +
	"(define-fun offerDoor () Bool (and (= ask 2) dialer))" +
	"(define-fun allow () Bool (and answered (not doorAnswer) (not doorOnly)))";

/**
 * SPEC-decidable I.budget (T23 P2.3): the door budget over the bytes and words a card shows, standalone, with the limits
 * passed in (tests read them from src/budget.ts, so the T13 report changes one file). Ties DOOR_SMT's overBudget to them;
 * showable is false when a word holds a character the card cannot show (review P2.3 #13).
 */
export const budgetSmt = (maxBytes: number, maxArgs: number) =>
	`(declare-const bytes Int)(declare-const nargs Int)(declare-const showable Bool)(assert (>= bytes 0))(assert (>= nargs 1))(assert (= overBudget (or (not showable) (> bytes ${maxBytes}) (> nargs ${maxArgs}))))`;

/**
 * SPEC-boundary V20, V27, V19 (T23 P2.2): door/builtin.ts builtinFromFacts as SMT, standalone (not in Encoding.parts()).
 * The machine fact is not free: it holds only for ssh (prog 0) whose destination is the answered machine and whose remote
 * script pi-guard can read; scp (1), rsync (2) and git (3) never have it. A push is git's (3) or a remote script's (ssh, 0;
 * review P2.2 F12); mustAsk (a saved ask rule, provenance; F14) asks like push and marked. retarget (ssh -l, -p, -i:
 * another account, port or key than the destination word names; F20) keeps the machine fact off. kind: 0 refuse, 1 card, 2 run-local, 3 run-pin,
 * 4 run-machine, 5 run-session. P2.3: overBudget (I.budget) refuses after local, as preflightRefused does.
 */
export const BUILTIN_VARS = ["member", "badProgram", "denied", "badOption", "badArg", "stdinScript", "gitRefused", "local", "preflightRefused", "configRefused", "overBudget", "refusedKey", "push", "marked", "mustAsk", "unexpandable", "pin", "session"] as const;
export const BUILTIN_SMT =
	BUILTIN_VARS.map((v) => `(declare-const ${v} Bool)`).join("") +
	"(declare-const prog Int)(declare-const dest Int)(declare-const answeredMachine Int)(declare-const hasMachine Bool)" +
	"(assert (and (>= prog 0) (<= prog 3)))(assert (=> push (or (= prog 0) (= prog 3))))" +
	"(declare-const retarget Bool)(define-fun machine () Bool (and hasMachine (= prog 0) (= dest answeredMachine) (not unexpandable) (not retarget)))" +
	"(define-fun kind () Int (ite (or (not member) badProgram denied badOption badArg stdinScript gitRefused) 0 (ite local 2 (ite (or preflightRefused configRefused overBudget refusedKey) 0 (ite (or push marked mustAsk unexpandable) 1 (ite pin 3 (ite machine 4 (ite session 5 1))))))))";
