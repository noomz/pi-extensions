/**
 * SPEC-boundary I.door (T23, D6): the door verdict, pure. A door call is judged on the argv the box expanded (the static
 * gate saw only the text), in this order: (1) the caller (the relay checked the pid; here: the run is in flight in this
 * session), (2) hard-deny, then saved deny rules, on the argv as one command, (3, 8) the monitor: a session marked by a
 * secret read asks at every door call whatever answer exists, (4) the program, resolved on the host PATH: refused when
 * not found, when the box could write it, or when it is a refused door program, (5) an argument naming a guard path, a
 * never-list entry or a secret-named file (also in a flag value, a short-flag tail, a file:// URL or after ~/), or a
 * folder that is home, above it or holds a never-list entry (review P2.3 #2), or a relative path: refused, (6) a service start: refused (V23), (9) an answer in scope, else a card.
 * A saved allow rule never skips a door card (Open question 8). P2.1 serves the process-list helper (ps, pgrep); P2.3
 * adds plain doors: any other program not refused, within the budget (I.budget), never a built-in door program, and for
 * herdr never into pi's own pane (plain.ts); a plain call is a card every time (once, I.keep; give-up 7).
 */
import path from "node:path";
import { fileURLToPath } from "node:url";
import { serviceKind } from "../admit.ts";
import { type Boundary, crossingKey } from "../boundary.ts";
import { BUILD_CACHE_DIRS, containsNever, neverListEntry } from "../box/policy.ts";
import { q } from "../box/seatbelt.ts";
import { type Env, foldName, isGuardPath, isSecretPath, physical, scratchRoots, spellings, within } from "../effects.ts";
import { hardDenyBash } from "../harddeny.ts";
import { parseCommand } from "../parse.ts";
import { matches, type Rule } from "../rules.ts";
import { HELPER_ARGV } from "./ps.ts";
import { builtinDoorFamily, refusedDoorProgram } from "./programs.ts";
import { herdrOwnPane } from "./plain.ts";
import { fitsBudget } from "../budget.ts";

export type DoorKind = "helper" | "builtin" | "plain";
export interface DoorCall {
	run: string;
	pid: number;
	cwd: string;
	argv: string[];
}
export interface DoorCtx {
	env: Env;
	boundary: Pick<Boundary, "folders">;
	rules: readonly Rule[];
	/** The session read a secret (the monitor's mark): every door call asks. */
	marked: boolean;
	/** Session answers by crossing key. */
	answers: ReadonlyMap<string, "once" | "session">;
	/** Keys a card refused this session (V33: not asked again). */
	refused: ReadonlySet<string>;
	/** Run ids of this session's boxed calls in flight. */
	inflight: ReadonlySet<string>;
	/** The program's real path on the host PATH, every dir the box can write dropped; undefined: not found. */
	resolve: (prog: string) => string | undefined;
	/** Review 2, finding 9: the calling run's own writable folders and exact paths (its once grants among them). */
	writable?: readonly string[];
	/** A path exists (for a bare word that may name a file under the caller's cwd). */
	exists: (p: string) => boolean;
	/** P2.3 (review F9): pi's own herdr pane ($HERDR_PANE_ID of pi's process), if pi runs in herdr. */
	ownPane?: string;
	/** Review P2.3 #7 (SPEC-boundary §C): the monitor's provenance trace; a plain card notes an argument from third-party text. */
	monitor?: { cameFrom(args: string[]): { arg: string; source: string } | undefined };
}
/** Where a built-in door call runs (git: the repo) and which machine an ssh call names (P2.2). */
export interface DoorWhere {
	cwd?: string;
	machine?: string;
	/** git: the folder, repo and remotes its exact-call answer is for (review P2.2 F11). */
	where?: string;
}
export type DoorVerdict =
	| { kind: "refuse"; why: string }
	| ({ kind: "card"; door: DoorKind; key: string; program: string; argv: string[]; offers?: ("once" | "session" | "machine")[]; note?: string } & DoorWhere)
	/** pin: a sandbox pin covers the call as aeb7e07's sandboxCoverage did (review F5); local: it runs in the box. */
	| ({ kind: "run"; door: DoorKind; key: string; program: string; argv: string[]; answer: "once" | "session" | "machine" | "local" | "pin" } & DoorWhere);

/** The programs the helper door serves (P2.1). */
export const HELPER_PROGRAMS: ReadonlySet<string> = new Set(["ps", "pgrep"]);

const refuse = (why: string): DoorVerdict => ({ kind: "refuse", why });
/** A program name as APFS opens it (case folded). */
const fold = (s: string) => s.toLowerCase();

/** Review 2, finding 3: which helper view a served call gets, from the program the host resolves it to first. */
export function helperName(call: Pick<DoorCall, "argv">, ctx: Pick<DoorCtx, "resolve">): "ps" | "pgrep" {
	const argv0 = call.argv[0] ?? "";
	const real = ctx.resolve(argv0);
	const pick = (s: string) => (HELPER_PROGRAMS.has(fold(s)) ? (fold(s) as "ps" | "pgrep") : undefined);
	return (real ? pick(path.basename(real)) : undefined) ?? pick(argv0.slice(argv0.lastIndexOf("/") + 1)) ?? "ps";
}

/**
 * A folder the box can write: a session folder, a scratch dir, a build cache, or (review 2, finding 9) a folder or exact
 * path the calling run's own box was given (once grants). A program there is the box's. Caches under home as spelled and
 * as resolved; on darwin compared folded too (APFS opens ~/.CACHE as ~/.cache).
 */
export function boxCanWrite(p: string, ctx: Pick<DoorCtx, "env" | "boundary" | "writable">): boolean {
	const homes = [...new Set([ctx.env.home, physical(ctx.env.home) ?? ctx.env.home])];
	const caches = homes.flatMap((h) => BUILD_CACHE_DIRS.map((d) => path.join(h, d)));
	const dirs = [...ctx.boundary.folders.map((f) => f.path), ...scratchRoots(ctx.env), ...caches, ...(ctx.writable ?? [])];
	// Review P2.3 #9: p as spelled and as resolved, against each folder as spelled and as resolved (a link into one counts).
	const ps = spellings(p);
	const ds = [...new Set(dirs.flatMap((d) => [d, physical(d) ?? d]))];
	return ps.some((x) => ds.some((d) => within(x, d) || within(foldName(x), foldName(d))));
}

const relativeValue = (v: string) => v === "." || v === ".." || v.startsWith("./") || v.startsWith("../");
/** Review 2, findings 2 and 5: a ".." segment. The host resolves a link before "..", so no lexical check can follow it. */
const DOTDOT = /(?:^|\/)\.\.(?:\/|$)/;

/**
 * Review 2, finding 5: the values one argument may carry: itself, the text after each "=", ":" and "@" (--x=k=v=/abs,
 * @/abs, host:/abs), each tail of a short-flag cluster (-f/abs, -f~, -fa/../x), and each part of a list split on "," and ";".
 */
export function argValues(a: string): string[] {
	const out = new Set([a]);
	for (let i = 0; i < a.length; i++) if (a[i] === "=" || a[i] === ":" || a[i] === "@") out.add(a.slice(i + 1));
	if (a.startsWith("-") && !a.startsWith("--")) for (let i = 1; i < a.length && /[A-Za-z0-9]/.test(a[i]); i++) if (i + 1 < a.length) out.add(a.slice(i + 1));
	// Review P2.3 #11: a list value (--files=/a,/b; /a;/b) names each of its parts.
	for (const v of [...out]) if (/[,;]/.test(v)) for (const part of v.split(/[,;]/)) if (part) out.add(part);
	return [...out];
}

/**
 * A relative path argument: the door runs in a fixed folder, so a relative path would name something else there. Also a
 * relative value inside the argument (after "=", ":", "@", or a short-flag tail: --key=../x, -f., -f./x), and a value
 * naming another user's home (~user).
 */
function relativeArg(a: string, cwd: string, exists: (p: string) => boolean): boolean {
	if (relativeValue(a) || a.startsWith("~")) return true;
	if (argValues(a).slice(1).some((v) => relativeValue(v) || (v.startsWith("~") && v !== "~" && !v.startsWith("~/")))) return true;
	if (a.startsWith("-") || path.isAbsolute(a) || !a) return false;
	return cwd !== "" && path.isAbsolute(cwd) && exists(path.join(cwd, a));
}

/**
 * Review P2.3 #11: a file:// URL's path as the host tool reads it (percent-decoded, before any normalizing), or undefined
 * when it cannot be decoded (then the argument is refused: a tool may decode what this cannot).
 */
function fileUrlPath(v: string): string | undefined {
	try {
		const raw = decodeURIComponent(v.slice(7).replace(/^[^/]*/, ""));
		return fileURLToPath(`file://${v.slice(7)}`) && !raw.includes("\0") ? raw : undefined;
	} catch {
		return undefined;
	}
}

/**
 * Review F6, review 2 finding 5: the absolute paths one argument may name: each of its values (argValues), a file:// URL
 * in any case, each with ~ and ~/ expanded to home. Relative values are left to relativeArg: pgrep -fl tart and ps -o
 * pid=,comm= name no path.
 */
export function argPaths(a: string, home: string): string[] {
	const out = new Set<string>();
	for (const v of argValues(a)) {
		let p = v;
		if (/^file:\/\//i.test(p)) {
			const url = fileUrlPath(p);
			if (url === undefined) continue;
			p = url;
		}
		if (p === "~") p = home;
		else if (p.startsWith("~/")) p = path.join(home, p.slice(2));
		if (path.isAbsolute(p)) out.add(path.normalize(p));
	}
	return [...out];
}

/**
 * The facts doorVerdict decides on, in its order. Each is computed on its own, so the order lives in doorFromFacts only
 * (the props, Z3 and Dafny check it; Decide.DoorVerdict mirrors it).
 */
export interface DoorFacts {
	member: boolean;
	hardDenied: boolean;
	denyRule: boolean;
	refusedName: boolean;
	found: boolean;
	refusedReal: boolean;
	boxWritable: boolean;
	badArg: boolean;
	serviceStart: boolean;
	/** P2.3 (I.budget): the argv is over the budget or holds a character the card cannot show. */
	overBudget: boolean;
	/** P2.3 (review F9): herdr would type into or close pi's own pane (or may). */
	ownPane: boolean;
	/** The helper serves it, or a plain door may (not a built-in door program by name or real path). */
	served: boolean;
	refusedKey: boolean;
	/** P2.3 (I.keep, KEEP.door once): a plain door call; it asks every time, whatever answer its key has. */
	plain: boolean;
	marked: boolean;
	/** An answer in scope under the call's key. */
	answered: boolean;
}
export const DOOR_FACTS = ["member", "hardDenied", "denyRule", "refusedName", "found", "refusedReal", "boxWritable", "badArg", "serviceStart", "overBudget", "ownPane", "served", "refusedKey", "plain", "marked", "answered"] as const;

/** SPEC-boundary I.door, V19 (T23): the verdict's kind from its facts. */
export function doorFromFacts(f: DoorFacts): DoorVerdict["kind"] {
	if (!f.member || f.hardDenied || f.denyRule || f.refusedName || !f.found || f.refusedReal || f.boxWritable || f.badArg || f.serviceStart || f.overBudget || f.ownPane || !f.served || f.refusedKey) return "refuse";
	return f.marked || f.plain || !f.answered ? "card" : "run";
}

/** A door call's facts and, for each refusal, the V38 line that names it. */
export function doorFacts(call: DoorCall, ctx: DoorCtx): { facts: DoorFacts; why: string | undefined; answer?: "once" | "session"; plain: boolean; key: string; real?: string } {
	const [argv0 = "", ...args] = call.argv;
	const name = argv0.slice(argv0.lastIndexOf("/") + 1);
	const real = name ? ctx.resolve(argv0) : undefined;
	const realName = real ? path.basename(real) : "";
	// Review 2, finding 3: APFS opens PS as ps and a link as its target, so hard-deny, saved deny rules and the service
	// check read the call under each name it may run as: as typed, as resolved, and both in lower case.
	const names = name ? [...new Set([argv0, ...(real ? [real] : []), fold(name), ...(realName ? [fold(realName)] : [])])] : [argv0];
	const parses = names.map((n) => {
		const text = [n, ...args].map(q).join(" ");
		return { text, parsed: parseCommand(text, ctx.env.root, ctx.env) };
	});
	const cmds = parses.flatMap((p) => (p.parsed.commands[0] ? [p.parsed.commands[0]] : []));
	const hd = name ? parses.map((p) => hardDenyBash(p.text, p.parsed, ctx.env)).find((x) => x !== undefined) : undefined;
	const deny = cmds.some((cmd) => ctx.rules.some((r) => r.effect === "deny" && matches(r, { tool: "bash", cmd }, ctx.env)));
	// Review 2, finding 11b: a bare word is read under the caller's cwd; a call whose cwd is not known is refused.
	let argWhy: string | undefined = path.isAbsolute(call.cwd) && !call.cwd.includes("\0") ? undefined : `pi-guard: ${name}: the door could not read the caller's folder`;
	const foldedEnv = { ...ctx.env, home: foldName(ctx.env.home) };
	for (const a of argWhy ? [] : args) {
		// Review 2, finding 5: a NUL ends the path a C program opens before the name these checks read.
		if (a.includes("\0")) {
			argWhy = `pi-guard: ${name}: an argument holds a NUL byte`;
			break;
		}
		if (relativeArg(a, call.cwd, ctx.exists)) {
			argWhy = `pi-guard: ${name}: the door takes absolute paths only (${a})`;
			break;
		}
		// Review 2, findings 2 and 5: ".." anywhere in a path value, absolute or not (a link before it would be followed).
		// Review P2.3 #11: a file:// URL is read decoded (%2e%2e is ..), and one that cannot be decoded is refused.
		const urls = argValues(a).filter((v) => /^file:\/\//i.test(v));
		if (urls.some((u) => fileUrlPath(u) === undefined)) {
			argWhy = `pi-guard: ${name}: the door cannot read the file:// URL in ${a}`;
			break;
		}
		if (argValues(a).some((v) => DOTDOT.test(v)) || urls.some((u) => DOTDOT.test(fileUrlPath(u) ?? ""))) {
			argWhy = `pi-guard: ${name}: the door takes no .. in a path (${a})`;
			break;
		}
		for (const p of argPaths(a, ctx.env.home)) {
			// Review 2, finding 2: guard and never paths over every spelling, folded (as ungrantable reads them).
			const ps = spellings(p);
			if (ps.some((x) => isGuardPath(x, ctx.env)) || ps.map(foldName).some((k) => isGuardPath(k, foldedEnv))) argWhy = `pi-guard: ${name}: ${p} is pi-guard's own`;
			const never = argWhy ? undefined : ps.map((x) => neverListEntry(x, ctx.env)).find((x) => x);
			if (never) argWhy = `pi-guard: ${name}: ${p} is under ${never.entry} (${never.list})`;
			// Review P2.3 #2 (I.never): home, a folder above it, or one holding a never-list entry, over every spelling.
			if (!argWhy && ps.some((x) => containsNever(x, ctx.env))) argWhy = `pi-guard: ${name}: ${p} is home, above it, or holds a folder pi-guard never lets a program outside the sandbox see`;
			if (!argWhy && spellings(p).some((x) => isSecretPath(x, ctx.env, true))) argWhy = `pi-guard: ${name}: ${p} is a secret-named file`;
			if (argWhy) break;
		}
		if (argWhy) break;
	}
	// P2.3: the helper (ps, pgrep by name or real path), else a plain door; a built-in door program never reaches a plain one.
	const helper = HELPER_PROGRAMS.has(fold(name)) || HELPER_PROGRAMS.has(fold(realName));
	const builtinFamily = [name, realName].map(builtinDoorFamily).find((n) => n !== undefined);
	const key = helper ? crossingKey({ kind: "helper" }) : crossingKey({ kind: "door", program: real ?? argv0, args });
	const answer = ctx.answers.get(key);
	const budget = fitsBudget(call.argv);
	const paneWhy = [fold(name), fold(realName)].includes("herdr") ? herdrOwnPane(args, ctx.ownPane) : undefined;
	const facts: DoorFacts = {
		member: ctx.inflight.has(call.run),
		hardDenied: hd !== undefined,
		denyRule: deny,
		refusedName: !name || refusedDoorProgram(name),
		found: real !== undefined,
		refusedReal: real !== undefined && refusedDoorProgram(realName),
		boxWritable: real !== undefined && boxCanWrite(real, ctx),
		badArg: argWhy !== undefined,
		serviceStart: cmds.some((cmd) => serviceKind(cmd) === "start"),
		overBudget: !budget.ok,
		ownPane: paneWhy !== undefined,
		served: helper || builtinFamily === undefined,
		refusedKey: ctx.refused.has(key),
		// A plain door call asks every time (KEEP.door: once): the plain fact, not a missing answer, makes it a card.
		plain: !helper,
		marked: ctx.marked,
		answered: answer !== undefined,
	};
	// The first refusing fact, in doorFromFacts's order, names the refusal.
	const whys: [boolean, string][] = [
		[!facts.member, "pi-guard: the door is only for calls of this session that are running now"],
		[facts.hardDenied, `pi-guard: ${name} refused at the door (${hd})`],
		[facts.denyRule, `pi-guard: ${name} refused at the door (denied by saved rule)`],
		[facts.refusedName, name ? `pi-guard: ${name} cannot run at a door: it would run whatever it is told next` : "pi-guard: the door got no program"],
		[!facts.found, `pi-guard: ${name} was not found on this machine's PATH outside the sandbox's folders`],
		[facts.refusedReal, `pi-guard: ${name} is ${real}, which cannot run at a door`],
		[facts.boxWritable, `pi-guard: ${real} is in a folder the sandbox can write, so it cannot run at a door`],
		[facts.badArg, argWhy ?? ""],
		[facts.serviceStart, `pi-guard: ${name}: starting a service is refused (it would outlive the call)`],
		[facts.overBudget, budget.ok ? "" : budget.why],
		[facts.ownPane, paneWhy ?? ""],
		[!facts.served, `pi-guard: ${name} is ${builtinFamily}, which has no plain door: call it as ${builtinFamily}, as its own command`],
		[facts.refusedKey, helper ? `pi-guard: the process list was refused this session; ${name} is not asked again` : `pi-guard: the person refused ${[argv0, ...args].join(" ")} this session; it is not asked again`],
	];
	return { facts, why: whys.find(([hit]) => hit)?.[1], ...(answer ? { answer } : {}), plain: !helper, key, ...(real ? { real } : {}) };
}

export function doorVerdict(call: DoorCall, ctx: DoorCtx): DoorVerdict {
	const { facts, why, answer, plain, key, real } = doorFacts(call, ctx);
	const kind = doorFromFacts(facts);
	if (kind === "refuse") return { kind: "refuse", why: why ?? "pi-guard: refused at the door" };
	// P2.3 (I.door, give-up 7): a plain door call is a card showing the exact argv and the program as resolved, every time.
	if (plain) {
		// Review P2.3 #7 (§C): the door sees the expanded argv the static gate never saw; a word from third-party text is noted.
		const hit = ctx.monitor?.cameFrom(call.argv.slice(1));
		const note = hit ? `"${hit.arg.slice(0, 80)}" first appeared in the output of ${hit.source}, which a third party wrote` : undefined;
		return { kind: "card", door: "plain", key, program: real ?? call.argv[0], argv: call.argv, ...(note ? { note } : {}) };
	}
	const program = HELPER_ARGV[0];
	// (3, 8) A marked session asks every time; else (9) an answer in scope runs, none asks.
	return kind === "run" && answer ? { kind: "run", door: "helper", key, program, argv: call.argv, answer } : { kind: "card", door: "helper", key, program, argv: call.argv };
}
