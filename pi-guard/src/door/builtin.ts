/**
 * SPEC-boundary I.door (T23 P2.2, D6): the built-in doors for ssh, scp, rsync and git. A built-in door call is judged on
 * the argv the box expanded, with today's checks where they live: the full decide on the argv text (analyse: remote
 * hard-deny under REMOTE_ENV, a lifetime form in a remote script (V23), saved deny rules, the monitor, provenance and a
 * sandbox pin's sandboxCoverage), the ssh option allowlist before any ssh -G, the copy operand checks, and git's own
 * checks (refused globals, gitIsLocal, gitPreflight, code-bearing config the box can write). builtinFacts gathers the
 * facts (async: preflight and git config); builtinFromFacts orders them, pure, for the props, Z3 and Dafny.
 *
 * Scope of an answer (I.keep, Open questions 12 and 18): ssh takes once, the exact call for the session, or the machine
 * for the session (V20: ssh to that destination only); git fetch and ls-remote take once or the exact call; push asks
 * every time (V27); scp, rsync and a remote script expandRemote cannot read ask every time.
 */
import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { protectedRel, gitControlPaths } from "../code-bearing.ts";
import { analyse, type Decision } from "../decide.ts";
import { crossingKey } from "../boundary.ts";
import { neverListEntry, personOnly } from "../box/policy.ts";
import type { Preflight } from "../box/git-preflight.ts";
import { q } from "../box/seatbelt.ts";
import { type Env, foldName, gitArgs, gitBuiltin, gitGlobals, isGuardPath, isSecretPath, physical, spellings, tagsOf, within } from "../effects.ts";
import type { TraceMonitor } from "../monitor.ts";
import { INTERPRETERS, parseCommand, SHELLS } from "../parse.ts";
import { expandRemote, REMOTE_ENV } from "../remote.ts";
import type { Sandbox, SshConfig } from "../sandbox.ts";
import { doorEnv } from "./env.ts";
import { gitHostArgs, gitHostEnv, gitKeyAllowed } from "./git-host.ts";
import { argPaths, argValues, boxCanWrite, type DoorCall, type DoorCtx, type DoorVerdict } from "./verdict.ts";

export type BuiltinProgram = "ssh" | "scp" | "rsync" | "git";
export const BUILTIN_PROGRAMS: ReadonlySet<string> = new Set<BuiltinProgram>(["ssh", "scp", "rsync", "git"]);
export type BuiltinOffer = "once" | "session" | "machine";

export interface GitConfigEntry {
	/** As git config --show-origin prints it: file:<path>, command line:, blob:... */
	origin: string;
	key: string;
	value?: string;
}
/** What host git reads in the repo a door call runs in: its config and its common git dir (review P2.2 F11). */
export interface GitRepo {
	entries: GitConfigEntry[];
	/** The repo's common git dir, by real path. */
	commonDir: string;
}
export interface BuiltinCtx extends DoorCtx {
	/** Machines answered for this session (ssh destinations as typed: host or user@host). */
	machines: ReadonlySet<string>;
	/** settings.sandboxes: a pin runs without a card only what sandboxCoverage let through at aeb7e07 (review F5). */
	sandboxes: Sandbox[];
	monitor: TraceMonitor;
	sshConfig?: SshConfig;
	/** gitPreflight on the call, before a git door call runs on the host. */
	preflight: (argv: string[], cwd: string) => Promise<Preflight>;
	/** git config --show-origin --list and the common git dir, read in the repo the call runs in as the door runs git. */
	gitConfig: (cwd: string) => Promise<GitRepo>;
}

/** The facts builtinFromFacts decides on, in its order. */
export interface BuiltinFacts {
	member: boolean;
	/** Not found on the host PATH, not of its family by real path, or in a folder the box can write. */
	badProgram: boolean;
	/** analyse refused the argv text (hard-deny, a lifetime form, a saved deny rule, a never-list entry). */
	denied: boolean;
	badOption: boolean;
	badArg: boolean;
	/** ssh whose remote command reads a script from stdin, which the door closes (Open question 22). */
	stdinScript: boolean;
	/** git: a refused global, an ext:: URL, an alias, a folder outside the boundary, or pull, clone, submodule. */
	gitRefused: boolean;
	/** git that stays in the box (gitIsLocal), or rsync with no remote operand. */
	local: boolean;
	preflightRefused: boolean;
	configRefused: boolean;
	refusedKey: boolean;
	push: boolean;
	/** The monitor's mark, or the monitor would block this call's egress: a card whatever answer exists. */
	marked: boolean;
	/**
	 * Review P2.2 F14: a saved ask rule matched the argv text (forcedAsk), or its host, operand or URL came from third-party
	 * text (provenance): a card whatever answer exists, as at aeb7e07, where these were never boxed or answered for.
	 */
	mustAsk: boolean;
	/** ssh whose remote script expandRemote cannot read: a card every time, no answer covers it. */
	unexpandable: boolean;
	/** A sandbox pin covers the call as aeb7e07's sandboxCoverage did. */
	pin: boolean;
	machine: boolean;
	session: boolean;
}
export const BUILTIN_FACTS = ["member", "badProgram", "denied", "badOption", "badArg", "stdinScript", "gitRefused", "local", "preflightRefused", "configRefused", "refusedKey", "push", "marked", "mustAsk", "unexpandable", "pin", "machine", "session"] as const;
export type BuiltinKind = "refuse" | "card" | "run-local" | "run-pin" | "run-machine" | "run-session";

/** SPEC-boundary I.door, V19, V20, V27 (T23): the built-in verdict's kind from its facts. */
export function builtinFromFacts(f: BuiltinFacts): BuiltinKind {
	if (!f.member || f.badProgram || f.denied || f.badOption || f.badArg || f.stdinScript || f.gitRefused) return "refuse";
	if (f.local) return "run-local";
	if (f.preflightRefused || f.configRefused || f.refusedKey) return "refuse";
	if (f.push || f.marked || f.mustAsk || f.unexpandable) return "card";
	if (f.pin) return "run-pin";
	if (f.machine) return "run-machine";
	return f.session ? "run-session" : "card";
}

/** Subcommands that reach a remote at the built-in door. */
const GIT_REMOTE = new Set(["fetch", "ls-remote", "push"]);
/** Kept on the f432068 route (Open question 21): refused when one reaches the git shim from inside the box. */
const GIT_LEGACY = new Set(["pull", "clone", "submodule"]);
/** Globals that run host code or point git elsewhere (review F1). */
const GIT_REFUSED_GLOBAL = /^(-c|--config-env|--exec-path|--git-dir|--work-tree)(=|$)|^-c./;
/**
 * Review P2.2 F5 (owner decision: allowlists): the options git fetch, ls-remote and push take at the door, by exact long
 * name (git accepts unique abbreviations, which therefore fail here) and by short letter, per subcommand (push -u is
 * --set-upstream, ls-remote -u is --upload-pack). None names a program, a file to read or write, or submodule recursion.
 */
interface GitOptSpec {
	flags: ReadonlySet<string>;
	values: ReadonlySet<string>;
	/** Flags that may also carry "=value". */
	optional?: ReadonlySet<string>;
	short: string;
	shortValue: string;
}
const GIT_OPTS: Record<string, GitOptSpec> = {
	fetch: {
		flags: new Set(["--all", "--append", "--atomic", "--dry-run", "--force", "--keep", "--multiple", "--prune", "--prune-tags", "--no-tags", "--tags", "--quiet", "--verbose", "--progress", "--no-progress", "--unshallow", "--update-shallow", "--no-write-fetch-head", "--write-fetch-head", "--set-upstream", "--ipv4", "--ipv6", "--no-recurse-submodules", "--porcelain"]),
		values: new Set(["--depth", "--deepen", "--shallow-since", "--shallow-exclude", "--jobs"]),
		short: "afkmpPntqv46",
		shortValue: "j",
	},
	"ls-remote": { flags: new Set(["--heads", "--tags", "--branches", "--refs", "--quiet", "--exit-code", "--get-url", "--symref"]), values: new Set(["--sort"]), short: "htbq", shortValue: "" },
	push: {
		flags: new Set(["--all", "--branches", "--mirror", "--tags", "--follow-tags", "--no-follow-tags", "--dry-run", "--porcelain", "--delete", "--prune", "--force", "--force-if-includes", "--no-force-if-includes", "--atomic", "--no-atomic", "--set-upstream", "--quiet", "--verbose", "--progress", "--no-progress", "--no-verify", "--verify", "--ipv4", "--ipv6", "--thin", "--no-thin", "--no-recurse-submodules", "--force-with-lease", "--no-force-with-lease"]),
		values: new Set(["--push-option"]),
		optional: new Set(["--force-with-lease"]),
		short: "ndfuqv46",
		shortValue: "o",
	},
};
/** The first option of a remote git subcommand off its allowlist, or undefined. */
export function gitOptionBad(sub: string, args: readonly string[]): string | undefined {
	const spec = GIT_OPTS[sub];
	if (!spec) return sub;
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a === "--") return undefined;
		if (!a.startsWith("-") || a === "-") continue;
		if (a.startsWith("--")) {
			const eq = a.indexOf("=");
			const name = eq < 0 ? a : a.slice(0, eq);
			if (spec.values.has(name)) {
				if (eq < 0 && ++i >= args.length) return name;
				continue;
			}
			if (spec.flags.has(name) && (eq < 0 || spec.optional?.has(name))) continue;
			return name;
		}
		for (let j = 1; j < a.length; j++) {
			const ch = a[j];
			if (spec.shortValue.includes(ch)) {
				if (j + 1 === a.length && ++i >= args.length) return `-${ch}`;
				break;
			}
			if (!spec.short.includes(ch)) return `-${ch}`;
		}
	}
	return undefined;
}
/** Globals a remote git call may carry at the door (-C is consumed into its folder). */
const GIT_REMOTE_GLOBALS: ReadonlySet<string> = new Set(["--no-pager"]);

/**
 * Review P2.2 F4 (owner decision: allowlists): the ssh options the door takes. Flags: -4 -6 -C -q -v -T -t -n -a -x -k;
 * with a value: -o (its key on SSH_OPTION_KEYS), -p, -l, -i (an identity, checked as a path). Every other letter, such
 * as -I (a PKCS#11 library), -F, -E, -S, a forward, a proxy or -f, is refused.
 */
const SSH_FLAGS = new Set("46CqvTtnaxk");
const SSH_VALUE = new Set("opli");
const SSH_OPTION_KEYS = new Set(["batchmode", "connecttimeout", "serveraliveinterval", "serveralivecountmax", "stricthostkeychecking", "loglevel"]);
/** scp: -S, -F, -o (item 9), -J (a proxy) and -A (agent forwarding), -D (a local sftp-server program). */
const SCP_VALUE = new Set("cFiJloPSDX");
const SCP_REFUSED = new Set("SFoJAD");
/** rsync: options that run a program or follow links (item 8, 9), or read or write a host file the card does not show. */
const RSYNC_REFUSED_LONG = /^--(rsh|rsync-path|copy-links|copy-unsafe-links|files-from|include-from|exclude-from|password-file|log-file|write-batch|read-batch|only-write-batch|temp-dir|backup-dir|partial-dir|compare-dest|copy-dest|link-dest|filter|daemon|config|remote-option|early-input|sockopts)(=|$)/;
const RSYNC_REFUSED_SHORT = new Set("eLTfFM");

/** A family name: the program as typed or resolved, case folded. */
const fold = (s: string) => s.toLowerCase();
const DOTDOT = /(?:^|\/)\.\.(?:\/|$)/;

/** SPEC-boundary I.door (T23): git that stays in the box. Everything but fetch, ls-remote, push, pull, clone and submodule. */
export function gitIsLocal(argv: readonly string[]): boolean {
	const c = parseCommand(["git", ...argv.slice(1)].map(q).join(" "), "/", { home: "/", cdpath: false }).commands[0];
	const sub = c ? gitArgs(c)[0] : undefined;
	return sub === undefined || (!GIT_REMOTE.has(sub) && !GIT_LEGACY.has(sub));
}

interface SshSplit {
	host?: string;
	command: string[];
	bad?: string;
	/** -i values: identities, read by ssh only. */
	identities: string[];
	/** -l, -p or -i: another account, port or key than the destination word says, so no machine answer covers it (V20). */
	retarget?: boolean;
}
/** OpenSSH's own split: options, destination, more options, then the command. */
export function sshSplit(args: readonly string[]): SshSplit {
	const out: SshSplit = { command: [], identities: [] };
	let optionsDone = false;
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (!optionsDone && a === "--") {
			optionsDone = true;
			continue;
		}
		if (!optionsDone && a.startsWith("-") && a !== "-") {
			for (let j = 1; j < a.length; j++) {
				const ch = a[j];
				if (SSH_FLAGS.has(ch)) continue;
				if (!SSH_VALUE.has(ch)) return { ...out, bad: `-${ch}` };
				const value = j + 1 < a.length ? a.slice(j + 1) : args[++i];
				if (value === undefined) return { ...out, bad: `-${ch}` };
				if (ch === "o") {
					const key = value.split(/[=\s]/)[0].toLowerCase();
					if (!SSH_OPTION_KEYS.has(key)) return { ...out, bad: `-o ${value}` };
				}
				if (ch === "i") out.identities.push(value);
				if (ch === "l" || ch === "p" || ch === "i") out.retarget = true;
				break;
			}
			continue;
		}
		if (out.host !== undefined) return { ...out, command: args.slice(i) };
		out.host = a;
	}
	return out;
}

/** Open question 22: a remote command that reads its script from stdin (none, a bare shell or interpreter, sh -s). */
export function readsStdin(command: readonly string[]): boolean {
	const words = command.flatMap((w) => w.split(/\s+/)).filter(Boolean);
	if (!words.length) return true;
	const prog = path.basename(words[0]);
	if (!SHELLS.has(prog) && !INTERPRETERS.has(prog) && !INTERPRETERS.has(prog.replace(/[\d.]+$/, ""))) return false;
	const rest = words.slice(1);
	if (rest.some((w) => w === "-c" || w === "-e" || /^-[a-z]*c$/.test(w))) return false;
	return rest.every((w) => w.startsWith("-"));
}

/** rsync with no remote operand and none of -e, --rsh or --rsync-path (review F11d). */
function rsyncLocal(args: readonly string[]): boolean {
	const rsh = args.some((a) => /^--(rsh|rsync-path)(=|$)/.test(a) || (/^-[^-]/.test(a) && a.slice(1).includes("e")));
	return !rsh && !args.some((a) => !a.startsWith("-") && isRemoteOperand(a));
}

const isRemoteOperand = (a: string) => /^(rsync|scp|sftp):\/\//i.test(a) || (!a.startsWith("/") && /^[^/]*:/.test(a));

interface Copy {
	operands: string[];
	recursive: boolean;
	bad?: string;
}
function copySplit(program: "scp" | "rsync", args: readonly string[]): Copy {
	const out: Copy = { operands: [], recursive: false };
	let done = false;
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (!done && a === "--") {
			done = true;
			continue;
		}
		if (done || !a.startsWith("-") || a === "-") {
			out.operands.push(a);
			continue;
		}
		if (a.startsWith("--")) {
			if (program === "scp" || RSYNC_REFUSED_LONG.test(a)) return { ...out, bad: a.split("=")[0] };
			if (a === "--recursive" || a === "--archive") out.recursive = true;
			continue;
		}
		const value = program === "scp" ? SCP_VALUE : new Set("B");
		const refused = program === "scp" ? SCP_REFUSED : RSYNC_REFUSED_SHORT;
		for (let j = 1; j < a.length; j++) {
			const ch = a[j];
			if (refused.has(ch)) return { ...out, bad: `-${ch}` };
			if (ch === "r" || (program === "rsync" && ch === "a")) out.recursive = true;
			if (value.has(ch)) {
				if (j + 1 === a.length) i++;
				break;
			}
		}
	}
	return out;
}

/** The folders of the session's boundary, by real path. */
const folderRoots = (ctx: Pick<DoorCtx, "boundary">) => ctx.boundary.folders.map((f) => physical(f.path) ?? f.path);
const inFolders = (p: string, roots: readonly string[]) => roots.some((r) => within(p, r) || within(foldName(p), foldName(r)));

/** Guard, never-list and secret paths named by one argument; the V38 line or undefined. */
function pathWhy(name: string, a: string, env: Env): string | undefined {
	const foldedEnv = { ...env, home: foldName(env.home) };
	for (const p of argPaths(a, env.home)) {
		const ps = spellings(p);
		if (ps.some((x) => isGuardPath(x, env)) || ps.map(foldName).some((k) => isGuardPath(k, foldedEnv))) return `pi-guard: ${name}: ${p} is pi-guard's own`;
		const never = ps.map((x) => neverListEntry(x, env)).find((x) => x);
		if (never) return `pi-guard: ${name}: ${p} is under ${never.entry} (${never.list})`;
		if (ps.some((x) => isSecretPath(x, env, true))) return `pi-guard: ${name}: ${p} is a secret-named file`;
	}
	return undefined;
}

/** Item 8: an upload source, and with -r or -a everything under it: no link leaving the boundary, no secret, no never entry. */
function uploadWhy(name: string, src: string, recursive: boolean, ctx: DoorCtx, roots: readonly string[], max = 20_000): string | undefined {
	const stack = [src];
	let seen = 0;
	while (stack.length) {
		const p = stack.pop() as string;
		if (++seen > max) return `pi-guard: ${name}: ${src} holds more than ${max} entries, too many to check at the door`;
		const st = fs.lstatSync(p, { throwIfNoEntry: false });
		if (!st) continue;
		if (st.isSymbolicLink()) {
			const real = physical(p);
			if (!real || !inFolders(real, roots)) return `pi-guard: ${name}: ${p} is a link that leaves the session's folders`;
		}
		const why = pathWhy(name, p, ctx.env);
		if (why) return why;
		if (recursive && st.isDirectory()) for (const e of fs.readdirSync(p)) stack.push(path.join(p, e));
	}
	return undefined;
}

/** Item 8: a download target is a real path in a boundary folder, not a link, not protected, not a person-only path. */
function downloadWhy(name: string, dest: string, ctx: DoorCtx, roots: readonly string[]): string | undefined {
	const st = fs.lstatSync(dest, { throwIfNoEntry: false });
	if (st?.isSymbolicLink()) return `pi-guard: ${name}: the target ${dest} is a link`;
	const real = st ? physical(dest) : (() => {
		const dir = physical(path.dirname(dest));
		return dir ? path.join(dir, path.basename(dest)) : null;
	})();
	const root = real ? roots.find((r) => within(real, r)) : undefined;
	if (!real || !root) return `pi-guard: ${name}: the target ${dest} is outside the session's folders`;
	if (protectedRel(path.relative(root, real)) || gitControlPaths(root, ctx.env).some((g) => within(real, g)) || personOnly(real, ctx.env))
		return `pi-guard: ${name}: the target ${dest} is a protected path`;
	return undefined;
}

export interface BuiltinGathered {
	facts: BuiltinFacts;
	why?: string;
	program: BuiltinProgram;
	key: string;
	real?: string;
	/** Where host git runs (the repo), for git only. */
	cwd?: string;
	/** The argv the door runs: git's -C consumed into cwd (review P2.2 F3); the call's own argv otherwise. */
	argv: string[];
	offers: BuiltinOffer[];
	machine?: string;
	note?: string;
	where?: string;
}

/** A built-in door call's facts and, for the first refusal, its V38 line. */
export async function builtinFacts(call: DoorCall, program: BuiltinProgram, ctx: BuiltinCtx): Promise<BuiltinGathered> {
	const [argv0 = "", ...args] = call.argv;
	const name = program;
	const real = ctx.resolve(argv0);
	const roots = folderRoots(ctx);
	const f: BuiltinFacts = { member: ctx.inflight.has(call.run), badProgram: false, denied: false, badOption: false, badArg: false, stdinScript: false, gitRefused: false, local: false, preflightRefused: false, configRefused: false, refusedKey: false, push: false, marked: ctx.marked, mustAsk: false, unexpandable: false, pin: false, machine: false, session: false };
	const whys: [keyof BuiltinFacts, string][] = [];
	const set = (k: keyof BuiltinFacts, why: string) => {
		if (!f[k]) whys.push([k, why]);
		f[k] = true;
	};
	if (!f.member) whys.push(["member", "pi-guard: the door is only for calls of this session that are running now"]);
	if (!real) set("badProgram", `pi-guard: ${name} was not found on this machine's PATH outside the sandbox's folders`);
	else if (fold(path.basename(real)) !== program) set("badProgram", `pi-guard: ${name} is ${real}, which is not ${program}, so it cannot run at its door`);
	else if (boxCanWrite(real, ctx)) set("badProgram", `pi-guard: ${real} is in a folder the sandbox can write, so it cannot run at a door`);
	const okCwd = path.isAbsolute(call.cwd) && !call.cwd.includes("\0");
	if (!okCwd || call.argv.some((a) => a.includes("\0"))) set("badArg", okCwd ? `pi-guard: ${name}: an argument holds a NUL byte` : `pi-guard: ${name}: the door could not read the caller's folder`);

	// D6 (2): the full decide on the argv text, as at aeb7e07 (review F2b). The option checks come first: analyse may run
	// ssh -G for a pinned host (sandboxCoverage), which must never see a box-chosen -F.
	const text = [program, ...args].map(q).join(" ");
	let key = crossingKey({ kind: "builtin", program, args });
	let offers: BuiltinOffer[] = ["once", "session"];
	let machine: string | undefined;
	let cwd: string | undefined;
	let decided: Decision | undefined;
	let gitSub: string | undefined;
	let canonical: string[] = call.argv;
	let where: string | undefined;
	const decide = () => {
		const a = analyse({ tool: "bash", input: { command: text } }, { env: { ...ctx.env }, cwd: okCwd ? call.cwd : ctx.env.root, rules: [...ctx.rules], monitor: ctx.monitor, sandboxes: ctx.sandboxes, ...(ctx.sshConfig ? { sshConfig: ctx.sshConfig } : {}) });
		return a.final ?? a.pending;
	};

	if (program === "ssh") {
		const s = sshSplit(args);
		if (s.bad) set("badOption", `pi-guard: ssh: ${s.bad} is not an option the ssh door takes (allowed: -o ${[...SSH_OPTION_KEYS].join(", ")}; no forwards, proxies, control sockets or config files)`);
		else if (s.host === undefined) set("badArg", "pi-guard: ssh: no destination");
		else if (readsStdin(s.command)) set("stdinScript", `pi-guard: ssh: the door gives ssh no stdin, so a script on stdin cannot reach ${s.host}; pass the script as the remote command (ssh ${s.host} 'cmd1 && cmd2')`);
		// Review P2.2 F9: an identity, however spelled (-i x, -ix), is checked as every door path is, as typed and as
		// resolved: guard, never-list and secret names refuse it (aeb7e07's hard-deny refused a key read beside the network).
		for (const id of s.identities) {
			if (path.isAbsolute(id) && !DOTDOT.test(id)) {
				const real = physical(id);
				const why = pathWhy(name, id, ctx.env) ?? (real && real !== id ? pathWhy(name, real, ctx.env) : undefined);
				if (why) set("badArg", why);
			} else set("badArg", `pi-guard: ssh: the door takes an absolute -i path only (${id})`);
		}
		if (s.host !== undefined && !f.badOption) {
			machine = s.host;
			// V20: the machine answer is for the destination as typed; -l, -p or -i reach another account, port or key.
			offers = s.retarget ? ["once", "session"] : ["once", "session", "machine"];
			const c = parseCommand(text, okCwd ? call.cwd : "/", ctx.env).commands[0];
			const r = c ? expandRemote(c) : undefined;
			if (!r || !r.parsed.ok) {
				f.unexpandable = true;
				offers = ["once"];
			} else if (r.parsed.commands.some((rc) => tagsOf(rc, REMOTE_ENV).has("push") || tagsOf(rc, REMOTE_ENV).has("publish"))) {
				// Review P2.2 F12 (V27): a push or publish in the remote script is a push: the push card, once, whatever answer.
				f.push = true;
				key = crossingKey({ kind: "push" });
				offers = ["once"];
			}
		}
	} else if (program === "rsync" && rsyncLocal(args)) {
		// Review F11d: no remote operand and no remote shell: the client execs rsync in the box, in the caller's own folder,
		// so relative operands and local-only options are the box's business, not the door's.
		f.local = true;
	} else if (program === "scp" || program === "rsync") {
		const cp = copySplit(program, args);
		offers = ["once"];
		if (cp.bad) set("badOption", `pi-guard: ${name}: ${cp.bad} is not an option the ${name} door takes`);
		const remote = cp.operands.filter(isRemoteOperand);
		const local = cp.operands.filter((a) => !isRemoteOperand(a));
		for (const a of local) {
			if (!path.isAbsolute(a)) set("badArg", `pi-guard: ${name}: the door takes absolute local paths only (${a})`);
			else if (DOTDOT.test(a)) set("badArg", `pi-guard: ${name}: the door takes no .. in a path (${a})`);
		}
		if (!f.badArg && !f.badOption) {
			const dest = cp.operands.at(-1);
			const sources = cp.operands.slice(0, -1);
			if (program === "rsync" && remote.length === 0) set("badOption", "pi-guard: rsync: a remote shell option with no remote operand cannot run at the door");
			else if (dest !== undefined && isRemoteOperand(dest)) {
				for (const s of sources.filter((x) => !isRemoteOperand(x))) {
					const why = uploadWhy(name, s, cp.recursive, ctx, roots);
					if (why) set("badArg", why);
				}
			} else if (dest !== undefined) {
				const why = pathWhy(name, dest, ctx.env) ?? downloadWhy(name, dest, ctx, roots);
				if (why) set("badArg", why);
			}
		}
	} else {
		const c = parseCommand(text, okCwd ? call.cwd : "/", ctx.env).commands[0];
		const globals = c ? gitGlobals(c) : [];
		const rest = c ? gitArgs(c) : [];
		gitSub = rest[0];
		const refusedGlobal = globals.find((g) => GIT_REFUSED_GLOBAL.test(g));
		const ext = call.argv.find((x) => argValues(x).some((v) => /^(ext|fd)::/i.test(v)));
		// Review P2.2 F3: -C resolved once, in order, each step from the real folder before it (so a link is followed before
		// the next step, as git's chdir does; no ".." in a -C value); the -C words are consumed, so preflight, the config
		// check, the card and the run all see one call: canonical argv in realDir.
		let dir = okCwd ? call.cwd : "";
		let badC: string | undefined;
		const kept: string[] = [];
		for (let i = 0; i < globals.length; i++) {
			if (globals[i] !== "-C") {
				kept.push(globals[i]);
				continue;
			}
			const v = globals[++i];
			if (v === undefined || v === "" || DOTDOT.test(v)) {
				badC = v ?? "";
				break;
			}
			const base = dir ? physical(dir) : null;
			dir = base ? path.resolve(base, v) : "";
		}
		const realDir = dir && badC === undefined ? physical(dir) : null;
		canonical = ["git", ...kept, ...rest];
		if (!c) set("gitRefused", "pi-guard: git: the door could not read this call");
		else if (badC !== undefined) set("gitRefused", `pi-guard: git: the door takes a -C folder with no .. and not empty (${JSON.stringify(badC)})`);
		else if (refusedGlobal) set("gitRefused", `pi-guard: git: ${refusedGlobal.split("=")[0]} is refused at the git door (it can run a program on this machine)`);
		else if (ext) set("gitRefused", `pi-guard: git: an ext:: or fd:: URL is refused at the git door (${ext})`);
		else if (gitSub !== undefined && GIT_LEGACY.has(gitSub)) set("gitRefused", `pi-guard: git ${gitSub} does not run at the git door (its merge, checkout and hooks would run outside the sandbox); run it as its own command, not inside a script`);
		else if (gitSub !== undefined && !gitBuiltin(gitSub)) set("gitRefused", `pi-guard: git: ${gitSub} is not a git command (an alias or an add-on runs whatever it names), so it cannot run at the git door`);
		else if (!realDir || !inFolders(realDir, roots)) set("gitRefused", `pi-guard: git: ${dir || "this folder"} is outside the session's folders, so git cannot run at its door there`);
		if (!f.gitRefused) {
			cwd = realDir ?? undefined;
			const remoteGlobal = kept.find((g) => !GIT_REMOTE_GLOBALS.has(g));
			const badOpt = gitSub === undefined ? undefined : gitOptionBad(gitSub, rest.slice(1));
			if (gitIsLocal(call.argv)) f.local = true;
			else if (remoteGlobal !== undefined) set("gitRefused", `pi-guard: git: ${remoteGlobal} is not a global option the git door takes (only -C and --no-pager)`);
			else if (badOpt !== undefined) set("gitRefused", `pi-guard: git: ${badOpt} is not an option the git door takes for ${gitSub} (exact names only; none that names a program or a file)`);
			else {
				for (const a of rest.slice(1)) {
					if (DOTDOT.test(a)) set("badArg", `pi-guard: git: the door takes no .. in a path (${a})`);
					const why = pathWhy(name, a, ctx.env);
					if (why) set("badArg", why);
				}
				if (gitSub === "push") {
					f.push = true;
					key = crossingKey({ kind: "push" });
					offers = ["once"];
				}
			}
		}
	}

	if (f.member && !f.badProgram && !f.badOption && !f.stdinScript && !f.gitRefused) {
		decided = decide();
		const stage = decided?.stage;
		if (decided?.decision === "deny") {
			if (stage === "monitor") f.marked = true;
			// A local exec stays in the box: only the refusals no answer opens apply to it (a marked session runs it too).
			else if (!f.local || ["hard-deny", "unsupervised", "deny-rule", "never"].includes(stage ?? "")) set("denied", `pi-guard: ${name} refused at the door (${decided.reason})`);
		}
	}
	// Item 10 (review F14b): a host, remote operand or repo URL that first appeared in third-party text: the card says so.
	const traced = program === "ssh" ? (machine !== undefined ? [machine] : []) : program === "git" ? args.filter((a) => !a.startsWith("-")) : args.filter(isRemoteOperand);
	const hit = ctx.monitor.cameFrom(traced);
	let note: string | undefined = hit ? `"${hit.arg.slice(0, 80)}" first appeared in the output of ${hit.source}, which a third party wrote` : undefined;
	if (!note && decided?.stage === "provenance" && decided.provenance) note = decided.reason;
	// Review P2.2 F14: a saved ask rule and provenance outrank every reusable answer (pin, machine, exact call).
	if (decided?.forcedAsk === true || decided?.stage === "provenance" || note !== undefined) f.mustAsk = true;
	if (decided?.decision === "allow" && /^covered by sandbox /.test(decided.reason)) f.pin = true;

	// Before a host git runs: the preflight, then code-bearing config from a file the box can write, on the canonical call.
	if (program === "git" && !f.local && cwd && builtinFromFacts(f) !== "refuse") {
		const pf = await ctx.preflight(canonical, cwd).catch((e): Preflight => ({ ok: false, why: String(e) }));
		if (!pf.ok) set("preflightRefused", `pi-guard: git: ${pf.why}`);
		const repo = await ctx.gitConfig(cwd).catch(() => undefined);
		if (!repo) set("configRefused", "pi-guard: git: the door could not read this repo's config");
		else {
			// Review P2.2 F1 (owner decision: an allowlist): read under the door's own setup (no system config, the guard's
			// empty global), every key from a file is the repo's, which the box can write: it must be on the allowlist.
			const hit = repo.entries.find((e) => e.origin !== "command line:" && !gitKeyAllowed(e.key));
			if (hit) set("configRefused", `pi-guard: git: ${hit.key} is set in ${hit.origin.replace(/^file:/, "")}, which the sandbox can write, and is not a key host git may take from it, so git cannot run at its door`);
			// Review P2.2 F11: an exact-call answer is for this folder, this repo and the remotes it names now.
			where = gitWhere(cwd, repo);
		}
	}
	if (program === "git" && !f.push && !f.local) key = crossingKey({ kind: "builtin", program, args: canonical.slice(1), ...(where !== undefined ? { where } : {}) });
	f.refusedKey = ctx.refused.has(key);
	if (f.refusedKey)
		whys.push(["refusedKey", f.push ? "pi-guard: the person refused a push this session; no git push is asked again until the session ends" : `pi-guard: the person refused ${program} ${args.join(" ")} this session; it is not asked again`]);
	if (machine !== undefined && !f.unexpandable && program === "ssh" && offers.includes("machine")) f.machine = ctx.machines.has(machine);
	f.session = offers.includes("session") && ctx.answers.get(key) === "session";
	const order = BUILTIN_FACTS as readonly string[];
	const first = whys.sort((a, b) => order.indexOf(a[0]) - order.indexOf(b[0]))[0];
	return { facts: f, ...(first ? { why: first[1] } : {}), program, key, argv: program === "git" ? canonical : call.argv, ...(real ? { real } : {}), ...(cwd ? { cwd } : {}), offers, ...(machine !== undefined && program === "ssh" ? { machine } : {}), ...(note ? { note } : {}), ...(where !== undefined ? { where } : {}) };
}

/** Review P2.2 F11: the folder, the repo (common git dir) and every remote URL an exact git answer is for. */
export function gitWhere(cwd: string, repo: GitRepo): string {
	const urls = repo.entries.filter((e) => /^remote\..+\.(url|pushurl)$/i.test(e.key)).map((e) => `${e.key}=${e.value ?? ""}`).sort();
	return JSON.stringify([cwd, repo.commonDir, ...urls]);
}

function hostGit(git: string, cwd: string, args: string[], doorHome: string): Promise<string> {
	return new Promise((resolve, reject) => {
		execFile(git, ["--no-pager", ...gitHostArgs(doorHome), ...args], { cwd, timeout: 2000, maxBuffer: 1 << 20, env: gitHostEnv(doorEnv(process.env, { builtin: true }), doorHome) }, (err, stdout) => {
			if (err && (err as { code?: unknown }).code !== 1) return reject(err);
			resolve(String(stdout));
		});
	});
}

/**
 * git config --show-origin --null --list and rev-parse --git-common-dir in cwd, read by the resolved host git with the
 * door's own flags and environment (one canonical invocation, review P2.2 F3). Each config record is
 * <origin>NUL<key>LF<value>NUL.
 */
export async function readGitConfig(git: string, cwd: string, doorHome: string): Promise<GitRepo> {
	const [list, common] = await Promise.all([hostGit(git, cwd, ["config", "--show-origin", "--null", "--list"], doorHome), hostGit(git, cwd, ["rev-parse", "--path-format=absolute", "--git-common-dir"], doorHome)]);
	const f = list.split("\0");
	const entries: GitConfigEntry[] = [];
	for (let i = 0; i + 1 < f.length; i += 2) {
		const nl = f[i + 1].indexOf("\n");
		entries.push({ origin: f[i], key: nl < 0 ? f[i + 1] : f[i + 1].slice(0, nl), ...(nl < 0 ? {} : { value: f[i + 1].slice(nl + 1) }) });
	}
	const dir = common.trim();
	if (!path.isAbsolute(dir)) throw new Error("no common git dir");
	return { entries, commonDir: physical(dir) ?? dir };
}

/** An ssh destination as typed: host or user@host, no options, ports or URLs. */
const DESTINATION = /^[A-Za-z0-9_][\w.-]*(@[A-Za-z0-9_][\w.-]*)?$/;

/**
 * SPEC-boundary I.boundary, I.keep (T23, Open question 23, review F14a): a door session answer from the session file,
 * re-checked before a resumed session gets it back (the file can be edited outside the box). A machine: a plain
 * destination; a built-in call: ssh or git fetch / ls-remote whose argv passes today's option checks, keyed as its card
 * keys it. The door judges every call again anyway.
 */
export function replayableDoorAnswer(a: { key: string; kind: "builtin"; argv: readonly string[]; where?: string } | { key: string; kind: "machine"; machine: string }): boolean {
	if (a.kind === "machine") return DESTINATION.test(a.machine) && a.key === crossingKey({ kind: "machine", name: a.machine });
	const [program, ...args] = a.argv;
	if (!Array.isArray(a.argv) || a.argv.some((x) => typeof x !== "string" || x.includes("\0"))) return false;
	// Review P2.2 F11: a git answer names its folder, repo and remotes; it matches only a call where they are the same now.
	if (program === "git" && typeof a.where !== "string") return false;
	if (a.key !== crossingKey({ kind: "builtin", program, args, ...(program === "git" ? { where: a.where } : {}) })) return false;
	if (program === "ssh") {
		const s = sshSplit(args);
		return !s.bad && s.host !== undefined && DESTINATION.test(s.host) && !readsStdin(s.command);
	}
	if (program !== "git" || gitIsLocal(a.argv)) return false;
	const c = parseCommand(a.argv.map(q).join(" "), "/", { home: "/", cdpath: false }).commands[0];
	if (!c || gitGlobals(c).some((g) => !GIT_REMOTE_GLOBALS.has(g))) return false;
	const rest = gitArgs(c);
	return (rest[0] === "fetch" || rest[0] === "ls-remote") && gitOptionBad(rest[0], rest.slice(1)) === undefined && !rest.some((x) => argValues(x).some((v) => /^(ext|fd)::/i.test(v)));
}

export async function builtinVerdict(call: DoorCall, program: BuiltinProgram, ctx: BuiltinCtx): Promise<DoorVerdict> {
	const g = await builtinFacts(call, program, ctx);
	const kind = builtinFromFacts(g.facts);
	const real = g.real ?? program;
	const extra = { ...(g.cwd ? { cwd: g.cwd } : {}), ...(g.machine !== undefined ? { machine: g.machine } : {}), ...(g.where !== undefined ? { where: g.where } : {}) };
	if (kind === "refuse") return { kind: "refuse", why: g.why ?? `pi-guard: ${program} refused at the door` };
	if (kind === "card") return { kind: "card", door: "builtin", key: g.key, program: real, argv: g.argv, offers: g.offers, ...extra, ...(g.note ? { note: g.note } : {}) };
	const answer = kind === "run-local" ? "local" : kind === "run-pin" ? "pin" : kind === "run-machine" ? "machine" : "session";
	return { kind: "run", door: "builtin", key: g.key, program: real, argv: g.argv, answer, ...extra };
}
