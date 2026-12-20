/**
 * SPEC-boundary I.door (T23, D6): the door verdict, pure. A door call is judged on the argv the box expanded (the static
 * gate saw only the text), in this order: (1) the caller (the relay checked the pid; here: the run is in flight in this
 * session), (2) hard-deny, then saved deny rules, on the argv as one command, (3, 8) the monitor: a session marked by a
 * secret read asks at every door call whatever answer exists, (4) the program, resolved on the host PATH: refused when
 * not found, when the box could write it, or when it is a refused door program, (5) an argument naming a guard path, a
 * never-list entry or a secret-named file (also in a flag value, a short-flag tail, a file:// URL or after ~/), or a
 * relative path: refused, (6) a service start: refused (V23), (9) an answer in scope, else a card.
 * A saved allow rule never skips a door card (Open question 8). P2.1 serves only the process-list helper (ps, pgrep).
 */
import path from "node:path";
import { fileURLToPath } from "node:url";
import { serviceKind } from "../admit.ts";
import { type Boundary, crossingKey } from "../boundary.ts";
import { BUILD_CACHE_DIRS, neverListEntry } from "../box/policy.ts";
import { q } from "../box/seatbelt.ts";
import { type Env, isGuardPath, isSecretPath, scratchRoots, spellings, within } from "../effects.ts";
import { hardDenyBash } from "../harddeny.ts";
import { parseCommand } from "../parse.ts";
import { matches, type Rule } from "../rules.ts";
import { HELPER_ARGV } from "./ps.ts";
import { refusedDoorProgram } from "./programs.ts";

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
	/** A path exists (for a bare word that may name a file under the caller's cwd). */
	exists: (p: string) => boolean;
}
export type DoorVerdict =
	| { kind: "refuse"; why: string }
	| { kind: "card"; door: DoorKind; key: string; program: string; argv: string[] }
	| { kind: "run"; door: DoorKind; key: string; program: string; argv: string[]; answer: "once" | "session" | "machine" | "local" };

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

/** A folder the box can write: a session folder, a scratch dir or a build cache. A program there is the box's. */
export function boxCanWrite(p: string, ctx: Pick<DoorCtx, "env" | "boundary">): boolean {
	const caches = BUILD_CACHE_DIRS.map((d) => path.join(ctx.env.home, d));
	return [...ctx.boundary.folders.map((f) => f.path), ...scratchRoots(ctx.env), ...caches].some((d) => within(p, d));
}

const relativeValue = (v: string) => v === "." || v === ".." || v.startsWith("./") || v.startsWith("../");

/**
 * A relative path argument: the door runs in a fixed folder, so a relative path would name something else there. Also a
 * relative value after "=" (--key=../x, if=../x) or in a short-flag tail (-f../x, -f.).
 */
function relativeArg(a: string, cwd: string, exists: (p: string) => boolean): boolean {
	if (relativeValue(a) || a.startsWith("~")) return true;
	const eq = a.indexOf("=");
	if (eq > 0 && relativeValue(a.slice(eq + 1))) return true;
	if (/^-[A-Za-z0-9]+?\.\.?(\/.*)?$/.test(a) && !a.startsWith("--")) return true;
	if (a.startsWith("-") || path.isAbsolute(a) || !a) return false;
	return cwd !== "" && path.isAbsolute(cwd) && exists(path.join(cwd, a));
}

/**
 * Review F6: the absolute paths one argument may name: itself, the value of --x=v (or k=v), the tail of a short-flag
 * cluster (-f/abs, -f~/x, -ffile:///x), a file:// URL, each with ~ and ~/ expanded to home. Relative values are left to
 * relativeArg, which reads the whole argument only: pgrep -fl tart and ps -o pid=,comm= name no path.
 */
export function argPaths(a: string, home: string): string[] {
	const values = [a];
	const eq = a.indexOf("=");
	if (eq > 0 && !path.isAbsolute(a)) values.push(a.slice(eq + 1));
	const tail = a.startsWith("--") ? null : /^-[A-Za-z0-9]+?((?:\/|~\/|file:\/\/).*)$/.exec(a);
	if (tail) values.push(tail[1]);
	const out = new Set<string>();
	for (const v of values) {
		let p = v;
		if (p.startsWith("file://")) {
			try {
				p = fileURLToPath(p);
			} catch {
				continue;
			}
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
	served: boolean;
	refusedKey: boolean;
	marked: boolean;
	answered: boolean;
}
export const DOOR_FACTS = ["member", "hardDenied", "denyRule", "refusedName", "found", "refusedReal", "boxWritable", "badArg", "serviceStart", "served", "refusedKey", "marked", "answered"] as const;

/** SPEC-boundary I.door, V19 (T23): the verdict's kind from its facts. */
export function doorFromFacts(f: DoorFacts): DoorVerdict["kind"] {
	if (!f.member || f.hardDenied || f.denyRule || f.refusedName || !f.found || f.refusedReal || f.boxWritable || f.badArg || f.serviceStart || !f.served || f.refusedKey) return "refuse";
	return f.marked || !f.answered ? "card" : "run";
}

/** A door call's facts and, for each refusal, the V38 line that names it. */
export function doorFacts(call: DoorCall, ctx: DoorCtx): { facts: DoorFacts; why: string | undefined; answer?: "once" | "session" } {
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
	let argWhy: string | undefined = path.isAbsolute(call.cwd) ? undefined : `pi-guard: ${name}: the door could not read the caller's folder`;
	for (const a of argWhy ? [] : args) {
		if (relativeArg(a, call.cwd, ctx.exists)) {
			argWhy = `pi-guard: ${name}: the door takes absolute paths only (${a})`;
			break;
		}
		for (const p of argPaths(a, ctx.env.home)) {
			if (isGuardPath(p, ctx.env)) argWhy = `pi-guard: ${name}: ${p} is pi-guard's own`;
			const never = argWhy ? undefined : neverListEntry(p, ctx.env);
			if (never) argWhy = `pi-guard: ${name}: ${p} is under ${never.entry} (${never.list})`;
			if (!argWhy && spellings(p).some((x) => isSecretPath(x, ctx.env, true))) argWhy = `pi-guard: ${name}: ${p} is a secret-named file`;
			if (argWhy) break;
		}
		if (argWhy) break;
	}
	const key = crossingKey({ kind: "helper" });
	const answer = ctx.answers.get(key);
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
		served: HELPER_PROGRAMS.has(fold(name)) || HELPER_PROGRAMS.has(fold(realName)),
		refusedKey: ctx.refused.has(key),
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
		[!facts.served, `pi-guard: no door for ${name} yet`],
		[facts.refusedKey, `pi-guard: the process list was refused this session; ${name} is not asked again`],
	];
	return { facts, why: whys.find(([hit]) => hit)?.[1], ...(answer ? { answer } : {}) };
}

export function doorVerdict(call: DoorCall, ctx: DoorCtx): DoorVerdict {
	const { facts, why, answer } = doorFacts(call, ctx);
	const kind = doorFromFacts(facts);
	if (kind === "refuse") return { kind: "refuse", why: why ?? "pi-guard: refused at the door" };
	const key = crossingKey({ kind: "helper" });
	const program = HELPER_ARGV[0];
	// (3, 8) A marked session asks every time; else (9) an answer in scope runs, none asks.
	return kind === "run" && answer ? { kind: "run", door: "helper", key, program, argv: call.argv, answer } : { kind: "card", door: "helper", key, program, argv: call.argv };
}
