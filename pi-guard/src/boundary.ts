/**
 * SPEC-decidable I.shadow, boundary shadow (SPEC-boundary T21): what a call would cross under the session-boundary
 * redesign, and how many cards that would cost under I.keep. Log only: nothing here decides a call, changes a card or a
 * tool result. Predicted from the parsed request for a call that runs on the host; observed from the kernel records of a
 * boxed run (I.record).
 */
import path from "node:path";
import { lifetimeWhy } from "./admit.ts";
import { HOST_ONLY } from "./box/boxable.ts";
import { configuredHidden, fixedHidden, neverWrittenPaths, personOnly } from "./box/policy.ts";
import { inRepo } from "./box/roots.ts";
import type { DenialRecord } from "./box/types.ts";
import { redact } from "./context.ts";
import { type Env, egressHost, isSecretPath, liveRoots, offLimitsRoot, pathArgs, physical, positional, readTargets, redirectTargets, scratchRoots, tagsOf, within, writeTargets } from "./effects.ts";
import type { ParseResult, SimpleCommand } from "./parse.ts";
import { hostname, transportEndpoints } from "./remote.ts";

export type Crossing =
	| { kind: "folder"; path: string }
	| { kind: "protected"; path: string }
	/** A git hook or config path in a session folder: each run asks, as at a65ce6c (NEVER_ALWAYS, G5). */
	| { kind: "control"; path: string }
	| { kind: "secret"; path: string }
	| { kind: "never"; path: string }
	| { kind: "host"; target: string }
	| { kind: "port"; port: string }
	| { kind: "socket"; path: string }
	| { kind: "machine"; name: string }
	| { kind: "door"; program: string; args: string[] }
	/** T24 P3.2 (I.job, I.keep): a door job, asked every time, never standing; keyed for V33 (refused for the session after No). */
	| { kind: "door-job"; program: string; args: string[] }
	/** T23: a built-in door call (ssh, git remote), keyed by its exact argv; git's also by where (folder, repo, remotes; review P2.2 F11). */
	| { kind: "builtin"; program: string; args: string[]; where?: string }
	| { kind: "helper" }
	| { kind: "push" }
	| { kind: "job"; why: string }
	| { kind: "mach"; service: string };
/** predicted-fallback (Codex review 2, C16): a boxed run whose kernel watch failed, predicted from its parsed request instead. */
export type Confidence = "observed" | "predicted" | "predicted-fallback";
export interface BoundaryShadow {
	confidence: Confidence;
	crossings: Crossing[];
	cards: number;
	/** Review F14: setuid exec records in the run's window that no mark ties to this run (logged in recorded, never a crossing). */
	unattributed?: number;
}
export interface KeepRule {
	card: "once" | "session" | "never";
	standing: boolean;
}

/** SPEC-boundary I.keep as data: how often a crossing asks, and whether /guard keep may make it standing. */
export const KEEP: Record<Crossing["kind"], KeepRule> = {
	folder: { card: "session", standing: true },
	protected: { card: "session", standing: true },
	control: { card: "once", standing: false },
	host: { card: "session", standing: true },
	socket: { card: "session", standing: true },
	machine: { card: "session", standing: true },
	secret: { card: "session", standing: false },
	port: { card: "session", standing: false },
	door: { card: "once", standing: true },
	"door-job": { card: "once", standing: false },
	helper: { card: "once", standing: true },
	builtin: { card: "session", standing: true },
	push: { card: "once", standing: false },
	never: { card: "never", standing: false },
	job: { card: "never", standing: false },
	mach: { card: "never", standing: false },
};

export function crossingKey(c: Crossing): string {
	switch (c.kind) {
		case "folder":
		case "protected":
		case "control":
		case "secret":
		case "never":
		case "socket":
			return `${c.kind}:${c.path}`;
		case "host":
			return `host:${c.target}`;
		case "port":
			return `port:${c.port}`;
		case "machine":
			return `machine:${c.name}`;
		case "door":
			return `door:${JSON.stringify([c.program, ...c.args])}`;
		case "door-job":
			return `door-job:${JSON.stringify([c.program, ...c.args])}`;
		case "builtin":
			return `builtin:${JSON.stringify([c.program, ...c.args])}${c.where !== undefined ? `@${c.where}` : ""}`;
		case "job":
			return `job:${c.why}`;
		case "mach":
			return `mach:${c.service}`;
		default:
			return c.kind;
	}
}

/**
 * I.boundary: the folder pi started in and its live worktrees when that folder is in a git repo; none otherwise. Started
 * in a folder below a repo's top, the folder itself, not the top, as at a65ce6c: widening to the top would let edit and
 * write (not checkpointed) reach the whole repo with no give-up (Gemini review of P1.2, finding 3; owner decision). A
 * folder that may never count as the project's (offLimitsRoot: home and above, a dot dir in home, a system or $PATH dir)
 * is left out (P1.1 review finding 5). live: the worktrees the call's own check already found (decide.ts analyse sets
 * env.roots = liveRoots(env)), so the shadow does not read every worktree again on the tool_call path.
 */
export function sessionFolders(env: Env, live?: readonly string[]): string[] {
	if (!inRepo(env.root)) return [];
	return [...new Set([env.root, ...(live ?? liveRoots(env))])].filter((p) => !offLimitsRoot(physical(p) ?? p, env));
}

export interface BoundaryFolder {
	path: string;
	/** A checkpoint can undo the session's writes there. */
	undo: boolean;
	from: "start" | "session" | "standing";
}
/**
 * SPEC-boundary I.boundary (T22): the session's boundary, built once at session_start and never re-read from git. The
 * view and the system-prompt text are built from this value only (V36). hosts..tools stay empty until T23..T25; the view
 * prints "none" for each.
 */
export interface Boundary {
	/** Folders the session may change, by real path. */
	folders: BoundaryFolder[];
	/** Exact protected paths answered (P1.3). */
	exact: string[];
	/** Reads stay wide minus the hidden list until T25. */
	reads: "wide-minus-hidden";
	never: { written: string[]; read: string[] };
	hosts: string[];
	ports: string[];
	sockets: string[];
	machines: string[];
	doors: string[];
	/** T24 (I.job): this session's jobs as /guard jobs lists them. */
	jobs: string[];
	/** T24 (V36): door jobs, outside the box (P3.2; empty until then). */
	doorJobs?: string[];
	/** T24 (D3, V36): jobs are on this session (the prompt says so). */
	jobsOn?: true;
	/** T24 (D3, V36): why jobs are off (the prompt says commands that leave a process running are refused). */
	jobsOff?: string;
	tools: string[];
	/** /guard off. */
	off: boolean;
	/** Why no call runs in the box this session (sandbox not set up, /guard box off, self-test failed); none: the box is on. */
	boxOff?: string;
}
export interface BoundaryInput {
	/** The live worktrees, when the caller already has them (liveRoots(env)). */
	live?: readonly string[];
	paused?: boolean;
	answers?: readonly BoundaryFolder[];
	exact?: readonly string[];
	boxOff?: string;
	/** T23 (V36): the session's doors as the view lists them ("process list (helper)", or "off (<why>)"). */
	doors?: readonly string[];
	/** T23 P2.5 (V36): the tools an admit entry admits, as the view lists them ("read from pi-better-sandbox (plain)"). */
	tools?: readonly string[];
	/** T23 P2.2 (V36): the machines answered for this session, as the view lists them ("omarchy-ts (session)"). */
	machines?: readonly string[];
	/** T23 P2.4 (V36): the sockets answered for this session, as the view lists them ("/tmp/s.sock (session)"). */
	sockets?: readonly string[];
	/** T24 (I.job): the session's jobs, as /guard jobs lists them. */
	jobs?: readonly string[];
	/** T24 (V36): door jobs (P3.2). */
	doorJobs?: readonly string[];
	/** T24 (D3): jobs on, or why not; neither: the boundary says nothing about jobs. */
	jobsOn?: boolean;
	jobsOff?: string;
}

/**
 * I.boundary: the session folders from the start (one entry per real path), then the answered ones; a fresh value. The
 * never lists come from the real home, as buildPolicy builds them for the box (V36).
 */
export function buildBoundary(env: Env, i: BoundaryInput): Boundary {
	const home = physical(env.home) ?? env.home;
	const seen = new Set<string>();
	const folders: BoundaryFolder[] = [];
	const add = (f: BoundaryFolder) => {
		const real = physical(f.path) ?? f.path;
		if (seen.has(real)) return;
		seen.add(real);
		// The checkpoint store refuses a root at or above home (store.ts snapshot, "too-broad"): no undo there.
		folders.push({ ...f, path: real, undo: f.undo && !within(home, real) });
	};
	for (const p of sessionFolders(env, i.live)) add({ path: p, undo: true, from: "start" });
	for (const f of i.answers ?? []) add(f);
	return {
		folders,
		exact: [...new Set(i.exact ?? [])],
		reads: "wide-minus-hidden",
		// The box's own hidden list: the fixed entries and the configured credential locations (V35).
		never: { written: neverWrittenPaths({ ...env, home }), read: [...new Set([...fixedHidden({ ...env, home }), ...configuredHidden(env).map((p) => physical(p) ?? p)])] },
		hosts: [],
		ports: [],
		sockets: [...new Set(i.sockets ?? [])],
		machines: [...new Set(i.machines ?? [])],
		doors: [...(i.doors ?? [])],
		jobs: [...(i.jobs ?? [])],
		doorJobs: [...(i.doorJobs ?? [])],
		...(i.jobsOff !== undefined ? { jobsOff: i.jobsOff } : i.jobsOn ? { jobsOn: true as const } : {}),
		tools: [...(i.tools ?? [])],
		off: i.paused === true,
		...(i.boxOff ? { boxOff: i.boxOff } : {}),
	};
}

const HELPERS = new Set(["ps", "pgrep"]);
const MACHINE = new Set(["ssh", "scp", "rsync", "sftp"]);
const LOOPBACK = /^(localhost|127(\.\d+){3}|::1|\[::1\])$/i;
const DEFAULT_PORT: Record<string, string> = { http: "80", https: "443" };

/** p, as spelled or by its real path, is at or under one of roots. */
const inside = (p: string, roots: readonly string[]) => {
	if (roots.some((r) => within(p, r))) return true;
	const real = physical(p);
	return real !== null && roots.some((r) => within(real, r));
};

/** The first URL argument's host and port (as written), for a net command with no ssh-style host. */
function urlOf(c: SimpleCommand): { scheme: string; host: string; port?: string } | undefined {
	for (const a of c.args) {
		const m = /^([a-z][a-z0-9+.-]*):\/\/(?:[^@/?#]*@)?(\[[^\]]+\]|[^/:?#]+)(?::(\d+))?/i.exec(a);
		if (m) return { scheme: m[1].toLowerCase(), host: m[2], ...(m[3] ? { port: m[3] } : {}) };
	}
	return undefined;
}

const door = (program: string, args: readonly string[]): Crossing => ({ kind: "door", program, args: args.map((a) => redact(a)) });

function netCrossing(c: SimpleCommand): Crossing {
	const ssh = egressHost(c);
	if (ssh !== undefined) return { kind: "host", target: hostname(ssh) };
	const url = urlOf(c);
	if (!url) return { kind: "host", target: "?" };
	const port = url.port ?? DEFAULT_PORT[url.scheme];
	if (LOOPBACK.test(url.host)) return { kind: "port", port: port ?? "?" };
	// Review F15: one key per host and port, the scheme's default port spelled out, as the kernel's record names it.
	return { kind: "host", target: port ? `${url.host}:${port}` : url.host };
}

/**
 * Review F15, SPEC-boundary I.door: a copy to another machine is an upload, asked on its own beside the machine. scp and
 * rsync upload when the last operand is remote; sftp may put files either way.
 */
function uploads(c: SimpleCommand): boolean {
	if (c.program === "sftp") return true;
	const last = positional(c).at(-1);
	return last !== undefined && transportEndpoints({ ...c, args: [last] }).length > 0;
}

/** Copy and link writers read their sources: only the last operand is written (mv removes its sources, so it writes them). */
const COPIERS = new Set(["cp", "ln", "install", "rsync"]);
function writtenPaths(c: SimpleCommand, env: Env): (string | null)[] {
	if (!COPIERS.has(c.program)) return writeTargets(c, env);
	const last = pathArgs(c, env).at(-1);
	return [...redirectTargets(c), ...(last === undefined ? [] : [last])];
}

/**
 * A write target as a crossing: a never-written or person-only path is never opened (I.never), else the folder holding
 * it; a command that writes its own working tree (git checkout) crosses that folder.
 */
const writeCrossing = (t: string, c: SimpleCommand, env: Env): Crossing =>
	personOnly(t, env) !== undefined ? { kind: "never", path: t } : { kind: "folder", path: t === c.cwd ? t : path.dirname(t) };

/**
 * Codex review 2, C16: every independent crossing of one command, not the first rule's: a helper, or else a door; the
 * machine, or else one egress (a push, a publish door or a host); each write outside the session folders; each secret
 * read; and a background job. The working folder outside counts only when the command crosses nothing else.
 */
function commandCrossing(c: SimpleCommand, folders: readonly string[], env: Env, why: string | undefined): Crossing[] {
	const out: Crossing[] = [];
	// A helper (ps, pgrep) is its program's own way out, never a door beside it.
	if (HELPERS.has(c.program)) out.push({ kind: "helper" });
	else if (Object.hasOwn(HOST_ONLY, c.program)) out.push(door(c.program, c.args));
	let machine = false;
	if (MACHINE.has(c.program)) {
		const remote = transportEndpoints(c)[0];
		if (remote !== undefined) {
			machine = true;
			out.push({ kind: "machine", name: hostname(remote) }, ...(c.program !== "ssh" && uploads(c) ? [door(c.program, c.args)] : []));
		}
	}
	const tags = tagsOf(c, env);
	if (!machine) {
		if (tags.has("push")) out.push({ kind: "push" });
		else if (tags.has("publish")) out.push(door(c.program, c.args));
		else if (tags.has("net")) out.push(netCrossing(c));
	}
	// Review F15: every parsed write target (a writer's operands and the output redirects), not the redirects only.
	const scratch = scratchRoots(env);
	const written = writtenPaths(c, env);
	for (const t of written) {
		if (t === null || t.startsWith("/dev/")) continue;
		const x = writeCrossing(t, c, env);
		if (x.kind === "folder" && (inside(t, folders) || inside(t, scratch))) continue;
		out.push(x);
	}
	out.push(...secretReads(c, written, env));
	if (!out.length && !tags.has("readonly") && c.cwd !== null && !inside(c.cwd, folders)) out.push({ kind: "folder", path: c.cwd });
	if (why !== undefined && (c.background || c.via.includes("nohup"))) out.push({ kind: "job", why });
	const keys = new Set<string>();
	return out.filter((x) => !keys.has(crossingKey(x)) && keys.add(crossingKey(x)));
}

/**
 * Codex review 2, C16: the secret files a command reads (its input redirects and the path operands it does not write),
 * as observedCrossings names a refused read: never when under the fixed hidden list, else secret.
 */
function secretReads(c: SimpleCommand, written: readonly (string | null)[], env: Env): Crossing[] {
	const out: Crossing[] = [];
	let hidden: string[] | undefined;
	for (const p of new Set([...readTargets(c), ...pathArgs(c, env)])) {
		if (p === null || written.includes(p) || !isSecretPath(p, env, true)) continue;
		hidden ??= fixedHidden(env);
		out.push(inside(p, hidden) ? { kind: "never", path: p } : { kind: "secret", path: p });
	}
	return out;
}

/**
 * Codex review 2, C16: what an edit or write call crosses, from its resolved path (no shell parse): never for a
 * never-written or person-only path, else the folder holding it when it is outside the session folders and scratch.
 */
export function fileCrossings(p: string | undefined, folders: readonly string[], env: Env): Crossing[] {
	if (p === undefined) return [];
	if (personOnly(p, env) !== undefined) return [{ kind: "never", path: p }];
	return inside(p, folders) || inside(p, scratchRoots(env)) ? [] : [{ kind: "folder", path: path.dirname(p) }];
}

/** What a call that runs on the host would cross, read from its parsed request alone: each command's crossings. */
export function predictedCrossings(parsed: ParseResult | undefined, folders: readonly string[], env: Env): Crossing[] {
	if (!parsed) return [];
	const lifetime = lifetimeWhy({ parsed });
	const why = lifetime === undefined ? undefined : redact(lifetime);
	const out: Crossing[] = [];
	for (const c of parsed.commands) out.push(...commandCrossing(c, folders, env, why));
	// A job no single command starts (a service start): the call outlives, so it is a job.
	if (why !== undefined && !out.some((x) => x.kind === "job")) out.push({ kind: "job", why });
	return out;
}

function networkCrossing(target: string): Crossing {
	const sock = /^(?:remote:)?(?:unix(?:-socket)?:)?(\/.*)$/.exec(target);
	if (sock) return { kind: "socket", path: sock[1] };
	const m = /^(?:remote:)?(.*):([^:]+)$/.exec(target);
	if (!m) return { kind: "host", target };
	const addr = m[1].replace(/^\[(.*)\]$/, "$1");
	return LOOPBACK.test(addr) ? { kind: "port", port: m[2] } : { kind: "host", target: `${addr}:${m[2]}` };
}

/**
 * What a boxed run crossed, from its kernel records (I.record): only the records the kernel tagged with this run. A setuid
 * exec record carries no mark and names the caller, so any process's can land in the window: it is no crossing of the
 * run (review F14), counted apart by unattributedSetuid. programs: the run's parsed command programs.
 */
export const unattributedSetuid = (recorded: readonly DenialRecord[]) =>
	recorded.filter((r) => r.op === "forbidden-exec-sugid" && !r.attributed).reduce((n, r) => n + (r.count ?? 1), 0);

export function observedCrossings(recorded: readonly DenialRecord[], programs: readonly string[], folders: readonly string[], env: Env): Crossing[] {
	let hidden: string[] | undefined;
	const out: Crossing[] = [];
	for (const r of recorded) {
		if (!r.attributed) continue;
		if (r.op === "forbidden-exec-sugid") out.push(programs.some((p) => HELPERS.has(p)) ? { kind: "helper" } : door("?", []));
		else if (r.op.startsWith("file-write")) out.push(personOnly(r.target, env) !== undefined ? { kind: "never", path: r.target } : inside(r.target, folders) ? { kind: "protected", path: r.target } : { kind: "folder", path: path.dirname(r.target) });
		else if (r.op === "network-outbound") out.push(networkCrossing(r.target));
		else if (r.op === "mach-lookup") out.push({ kind: "mach", service: r.target });
		else if (r.op.startsWith("process-exec")) {
			const program = path.basename(r.target);
			out.push(HELPERS.has(program) ? { kind: "helper" } : door(program, []));
		} else if (r.op.startsWith("file-read")) {
			hidden ??= fixedHidden(env);
			out.push(inside(r.target, hidden) ? { kind: "never", path: r.target } : { kind: "secret", path: r.target });
		}
	}
	// Gemini review G9: one crossing per key; cardsFor counts a key once anyway.
	const keys = new Set<string>();
	return out.filter((c) => {
		const k = crossingKey(c);
		if (keys.has(k)) return false;
		keys.add(k);
		return true;
	});
}

/**
 * I.keep: the cards a call's crossings would cost. Deduped by key within the call. No card for a "never" kind, a
 * standing key, a session kind the session already carded (either answer holds for the session), or a refused secret
 * read in a run that did not fail. A carded session crossing joins the returned seen set.
 */
export function cardsFor(crossings: readonly Crossing[], seen: ReadonlySet<string>, standing: ReadonlySet<string>, failed: boolean): { cards: number; seen: Set<string> } {
	const next = new Set(seen);
	const done = new Set<string>();
	let cards = 0;
	for (const c of crossings) {
		const key = crossingKey(c);
		if (done.has(key)) continue;
		done.add(key);
		const rule = KEEP[c.kind] as KeepRule | undefined;
		// A crossing of a kind this build does not know (a hostile or newer history) is not counted.
		if (!rule || rule.card === "never") continue;
		if (rule.standing && standing.has(key)) continue;
		if (rule.card === "session" && next.has(key)) continue;
		if (c.kind === "secret" && !failed) continue;
		cards++;
		if (rule.card === "session") next.add(key);
	}
	return { cards, seen: next };
}