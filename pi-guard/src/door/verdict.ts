/**
 * SPEC-boundary I.door (T23, D6): the door verdict, pure. A door call is judged on the argv the box expanded (the static
 * gate saw only the text), in this order: (1) the caller (the relay checked the pid; here: the run is in flight in this
 * session), (2) hard-deny, then saved deny rules, on the argv as one command, (3, 8) the monitor: a session marked by a
 * secret read asks at every door call whatever answer exists, (4) the program, resolved on the host PATH: refused when
 * not found, when the box could write it, or when it is a refused door program, (5) an argument naming a guard path or a
 * never-list entry, or a relative path: refused, (6) a service start: refused (V23), (9) an answer in scope, else a card.
 * A saved allow rule never skips a door card (Open question 8). P2.1 serves only the process-list helper (ps, pgrep).
 */
import path from "node:path";
import { serviceKind } from "../admit.ts";
import { type Boundary, crossingKey } from "../boundary.ts";
import { BUILD_CACHE_DIRS, neverListEntry } from "../box/policy.ts";
import { q } from "../box/seatbelt.ts";
import { type Env, isGuardPath, scratchRoots, within } from "../effects.ts";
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

/** A folder the box can write: a session folder, a scratch dir or a build cache. A program there is the box's. */
export function boxCanWrite(p: string, ctx: Pick<DoorCtx, "env" | "boundary">): boolean {
	const caches = BUILD_CACHE_DIRS.map((d) => path.join(ctx.env.home, d));
	return [...ctx.boundary.folders.map((f) => f.path), ...scratchRoots(ctx.env), ...caches].some((d) => within(p, d));
}

/** A relative path argument: the door runs in a fixed folder, so a relative path would name something else there. */
function relativeArg(a: string, cwd: string, exists: (p: string) => boolean): boolean {
	if (a === "." || a === ".." || a.startsWith("./") || a.startsWith("../") || a.startsWith("~")) return true;
	if (a.startsWith("-") || path.isAbsolute(a) || !a) return false;
	return cwd !== "" && path.isAbsolute(cwd) && exists(path.join(cwd, a));
}

export function doorVerdict(call: DoorCall, ctx: DoorCtx): DoorVerdict {
	// (1) The relay vouched for the pid; the run must be one of this session's calls in flight.
	if (!ctx.inflight.has(call.run)) return refuse("pi-guard: the door is only for calls of this session that are running now");
	const [argv0 = "", ...args] = call.argv;
	const name = argv0.slice(argv0.lastIndexOf("/") + 1);
	if (!name) return refuse("pi-guard: the door got no program");
	// (2) Hard-deny, then saved deny rules, on the argv as one command.
	const text = call.argv.map(q).join(" ");
	const parsed = parseCommand(text, ctx.env.root, ctx.env);
	const hd = hardDenyBash(text, parsed, ctx.env);
	if (hd) return refuse(`pi-guard: ${name} refused at the door (${hd})`);
	const cmd = parsed.commands[0];
	const deny = cmd && ctx.rules.find((r) => r.effect === "deny" && matches(r, { tool: "bash", cmd }, ctx.env));
	if (deny) return refuse(`pi-guard: ${name} refused at the door (denied by saved rule)`);
	// (4) The program, by name and by its real path on the host.
	if (refusedDoorProgram(name)) return refuse(`pi-guard: ${name} cannot run at a door: it would run whatever it is told next`);
	const real = ctx.resolve(argv0);
	if (!real) return refuse(`pi-guard: ${name} was not found on this machine's PATH outside the sandbox's folders`);
	const realName = path.basename(real);
	if (refusedDoorProgram(realName)) return refuse(`pi-guard: ${name} is ${real}, which cannot run at a door`);
	if (boxCanWrite(real, ctx)) return refuse(`pi-guard: ${real} is in a folder the sandbox can write, so it cannot run at a door`);
	// (5) Arguments: guard paths, never-list entries and relative paths.
	for (const a of args) {
		if (relativeArg(a, call.cwd, ctx.exists)) return refuse(`pi-guard: ${name}: the door takes absolute paths only (${a})`);
		const p = a.includes("=") && !path.isAbsolute(a) ? a.slice(a.indexOf("=") + 1) : a;
		if (!path.isAbsolute(p)) continue;
		if (isGuardPath(p, ctx.env)) return refuse(`pi-guard: ${name}: ${p} is pi-guard's own`);
		const never = neverListEntry(p, ctx.env);
		if (never) return refuse(`pi-guard: ${name}: ${p} is under ${never.entry} (${never.list})`);
	}
	// (6) A service start outlives the call (V23).
	if (cmd && serviceKind(cmd) === "start") return refuse(`pi-guard: ${name}: starting a service is refused (it would outlive the call)`);
	// P2.1: the process-list helper only.
	if (!HELPER_PROGRAMS.has(name) && !HELPER_PROGRAMS.has(realName)) return refuse(`pi-guard: no door for ${name} yet`);
	const key = crossingKey({ kind: "helper" });
	if (ctx.refused.has(key)) return refuse(`pi-guard: the process list was refused this session; ${name} is not asked again`);
	const program = HELPER_ARGV[0];
	// (3, 8) A marked session asks every time; else (9) an answer in scope runs, none asks.
	const answer = ctx.marked ? undefined : ctx.answers.get(key);
	return answer ? { kind: "run", door: "helper", key, program, argv: call.argv, answer } : { kind: "card", door: "helper", key, program, argv: call.argv };
}
