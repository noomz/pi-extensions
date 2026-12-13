/**
 * Checksum-pinned local script model (I.scripts).
 *
 * Kept strictly separate from the closed Rule language (src/rules.ts) so Dafny
 * proofs and the Z3 oracle remain unchanged.
 */
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { codeBearingWrite } from "./code-bearing.ts";
import {
	type Env,
	envDisplayOnly,
	inProject,
	isGuardPath,
	isSecretPath,
	onceOnly,
	onlySetsDir,
	pathArgs,
	physical,
	PROGRAM_DIRS,
	readTargets,
	scratchRoots,
	standardProgram,
	tagsOf,
	underScratch,
	within,
	writeTargets,
} from "./effects.ts";
import { gateOf } from "./gate.ts";
import { protectedWrite } from "./harddeny.ts";
import { commandGroups, DYN, expandHome, isWriteRedirect, type ParseResult, type SimpleCommand } from "./parse.ts";
import { globContains, globMatch, type Subject, tildePath } from "./rules.ts";

// ---------------------------------------------------------------------------
// Types & constants
// ---------------------------------------------------------------------------

export type ScriptScope = "session" | "project" | "global";
export type Sha256Digest = `sha256:${string}`;

export const MAX_SCRIPT_BYTES = 10 * 1024 * 1024;
export const SHA256_RE = /^sha256:[0-9a-f]{64}$/;

export interface ScriptEntry {
	path: string;
	invocationPath?: string;
	sha256: Sha256Digest;
	runner: string | null;
	runnerFlags: string[];
	allowArgs: boolean;
	exactArgs?: string[];
	pathGlob?: string;
	net?: boolean;
	scope: ScriptScope;
	source?: "config";
	conflict?: true;
	savedAt?: string;
	hits?: number;
	lastUsed?: string;
	approved?: string;
	bytes?: number;
}

export type ScriptCandidate = Omit<ScriptEntry, "scope" | "savedAt" | "source" | "conflict" | "hits" | "lastUsed" | "approved">;

export interface ScriptTarget {
	runner: string | null;
	rawPath: string;
	invocationPath: string;
	path: string;
	realPath: string | null;
	runnerFlags: string[];
	scriptArgs: string[];
}

export type PendingMutation = { kind: "file"; path: string } | { kind: "bash" };

export type ScriptMatch =
	| { status: "none" }
	| { status: "allow"; entry: ScriptEntry; sha256: Sha256Digest; target: ScriptTarget }
	| { status: "changed"; entry: ScriptEntry; expectedSha256: Sha256Digest; actualSha256: Sha256Digest; target: ScriptTarget; reason: string }
	| { status: "unverifiable"; entry?: ScriptEntry; target?: ScriptTarget; reason: string };

export interface ScriptDiskStatus {
	status: "ok" | "changed" | "missing" | "unverifiable";
	actualSha256?: Sha256Digest;
	reason?: string;
}

export interface RunnerSpec {
	requiredSubcommand?: string;
	optionalSubcommand?: string;
	safeSingleFlags: readonly string[];
	safePairs?: readonly (readonly [string, string])[];
	requireSlashOrTilde?: boolean;
	requireExtension?: RegExp;
	rejectUrl?: boolean;
}

const BUN_SCRIPT_EXT = /\.(?:[mc]?[jt]s|tsx)$/;
const PYTHON_VERSIONED = /^python3\.\d+$/;

const SHELL_SPEC: RunnerSpec = {
	safeSingleFlags: ["-e", "-u", "-x"],
	safePairs: [["-o", "pipefail"]],
	requireSlashOrTilde: true,
};

const PYTHON_SPEC: RunnerSpec = {
	safeSingleFlags: ["-u", "-B", "-E", "-I", "-s", "-S", "-O"],
};

export const RUNNER_SPECS: Readonly<Record<string, RunnerSpec>> = {
	sh: SHELL_SPEC,
	bash: SHELL_SPEC,
	dash: SHELL_SPEC,
	zsh: SHELL_SPEC,
	python: PYTHON_SPEC,
	python3: PYTHON_SPEC,
	node: {
		safeSingleFlags: ["--no-warnings"],
	},
	bun: {
		optionalSubcommand: "run",
		safeSingleFlags: [],
		requireSlashOrTilde: true,
		requireExtension: BUN_SCRIPT_EXT,
	},
	tsx: {
		safeSingleFlags: [],
	},
	"ts-node": {
		safeSingleFlags: [],
	},
	deno: {
		requiredSubcommand: "run",
		safeSingleFlags: ["-q", "--quiet"],
		rejectUrl: true,
	},
	perl: {
		safeSingleFlags: ["-w", "-T"],
	},
	ruby: {
		safeSingleFlags: ["-w"],
	},
	php: {
		safeSingleFlags: [],
	},
	uv: {
		requiredSubcommand: "run",
		safeSingleFlags: ["--script"],
		requireSlashOrTilde: true,
	},
};

export function runnerSpecFor(name: string): RunnerSpec | undefined {
	if (Object.hasOwn(RUNNER_SPECS, name)) return RUNNER_SPECS[name];
	if (PYTHON_VERSIONED.test(name)) return PYTHON_SPEC;
	return undefined;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function arrayEq(a: readonly string[], b: readonly string[]): boolean {
	return a.length === b.length && a.every((v, i) => v === b[i]);
}

function hasDotDot(p: string): boolean {
	return p.split("/").includes("..");
}

function isSlashPath(p: string): boolean {
	return p.includes("/");
}

function isUrlOperand(p: string): boolean {
	return /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(p) || /^(?:npm|jsr|node|data|file):/i.test(p);
}

function volumePath(p: string): string {
	return process.platform === "darwin" ? p.replace(/^\/System\/Volumes\/Data(?=\/)/, "") : p;
}

function canonicalEnv(env: Env): Env {
	return {
		...env,
		root: physical(env.root) ?? env.root,
		home: physical(env.home) ?? env.home,
	};
}

function rebaseAliasPrefix(p: string, from: string, to: string): string {
	if (from === to) return p;
	if (p === from) return to;
	if (p.startsWith(`${from}/`)) return `${to}${p.slice(from.length)}`;
	return p;
}

function scopeRank(entry: ScriptEntry): number {
	if (entry.source === "config") return 3;
	if (entry.scope === "session") return 0;
	if (entry.scope === "project") return 1;
	return 2;
}

// ---------------------------------------------------------------------------
// Environment policy
// ---------------------------------------------------------------------------

/**
 * Every prefixed assignment and earlier shell export/assignment reaching the
 * script invocation must be a safe display-only setting (no PYTHONPATH,
 * NODE_PATH, PERL5LIB, RUBYLIB, PHPRC, BUN_*, DENO_*, UV_*, VIRTUAL_ENV, etc.).
 */
export function scriptEnvSafe(c: SimpleCommand): boolean {
	const ok = (a: string) => a.includes("=") && envDisplayOnly(a);
	return c.assigns.every(ok) && c.envSet.every(ok);
}

// ---------------------------------------------------------------------------
// Shebang & fd-safe hashing
// ---------------------------------------------------------------------------

const MAX_SHEBANG_LINE = 256;

function validateShebang(buf: Buffer): string | undefined {
	if (buf.length < 2 || buf[0] !== 0x23 || buf[1] !== 0x21) {
		return "direct script must start with an exact #! shebang";
	}
	const nl = buf.indexOf(0x0a);
	const lineEnd = nl === -1 ? buf.length : nl;
	if (lineEnd > MAX_SHEBANG_LINE) {
		return `direct script shebang exceeds ${MAX_SHEBANG_LINE} bytes`;
	}
	const lineBuf = buf.subarray(0, lineEnd);
	if (lineBuf.includes(0x00)) {
		return "direct script shebang contains a NUL byte";
	}
	const rest = lineBuf.subarray(2).toString("utf8");
	if (rest.includes("\r")) {
		return "direct script shebang contains carriage return";
	}
	const trimmed = rest.replace(/^[ \t]+|[ \t]+$/g, "");
	if (!trimmed) {
		return "direct script shebang is empty";
	}
	const parts = trimmed.split(/[ \t]+/);

	// Form A: #!/usr/bin/env <runner> or #!/bin/env <runner>
	if (parts[0] === "/usr/bin/env" || parts[0] === "/bin/env") {
		if (parts.length !== 2) {
			return "env shebang must have exactly 2 tokens (no flags, -S, or VAR=val)";
		}
		const runner = parts[1];
		if (runner.includes("/") || runner.includes("=") || !runnerSpecFor(runner)) {
			return `unsupported env shebang runner "${runner}"`;
		}
		return undefined;
	}

	// Form B: #!<dir>/<runner> [safeSingleFlag]
	if (parts.length > 2) {
		return "direct shebang may have at most one safe flag";
	}
	const prog = parts[0];
	const dir = path.posix.dirname(prog);
	const runner = path.posix.basename(prog);
	const spec = PROGRAM_DIRS.includes(dir) && prog === `${dir}/${runner}` ? runnerSpecFor(runner) : undefined;
	if (!spec) {
		return `unsupported direct shebang interpreter "${prog}"`;
	}
	if (parts.length === 2) {
		const flag = parts[1];
		if (!spec.safeSingleFlags.includes(flag)) {
			return `disallowed shebang flag "${flag}" for ${runner}`;
		}
	}
	return undefined;
}

/**
 * Hash a canonical script path safely using a single nonblocking, no-follow fd.
 * Rejects symlinks, FIFOs, directories, hard-linked files, oversized files,
 * non-canonical paths, and (when requested) non-executable or non-Form-A/B shebangs.
 */
export function hashScript(
	realPath: string,
	opts?: { requireExecutableShebang?: boolean },
): { ok: true; sha256: Sha256Digest; bytes: number } | { ok: false; reason: string } {
	if (!realPath || !path.posix.isAbsolute(realPath) || realPath.includes("\0") || hasDotDot(realPath)) {
		return { ok: false, reason: "script path is not a valid canonical absolute path" };
	}
	const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0) | (fs.constants.O_NOFOLLOW ?? 0);
	let fd: number;
	try {
		fd = fs.openSync(realPath, openFlags);
	} catch (e) {
		const code = (e as NodeJS.ErrnoException).code;
		if (code === "ELOOP") return { ok: false, reason: "script path is a symlink (expected canonical regular file)" };
		if (code === "ENOENT") return { ok: false, reason: "script file does not exist" };
		if (code === "ENXIO") return { ok: false, reason: "script path is not a readable regular file" };
		return { ok: false, reason: `cannot open script: ${code ?? String(e)}` };
	}
	try {
		const st = fs.fstatSync(fd);
		if (!st.isFile()) return { ok: false, reason: "script path is not a regular file" };
		if (st.nlink !== 1) return { ok: false, reason: `script file has ${st.nlink} hard links (must be 1)` };
		if (st.size > MAX_SCRIPT_BYTES) return { ok: false, reason: `script exceeds ${MAX_SCRIPT_BYTES} byte limit` };

		const canonical = physical(realPath);
		if (canonical === null || canonical !== realPath) {
			return { ok: false, reason: "script path is not canonical" };
		}
		const lst = fs.lstatSync(realPath, { throwIfNoEntry: false });
		if (!lst || lst.dev !== st.dev || lst.ino !== st.ino) {
			return { ok: false, reason: "script file identity changed during verification" };
		}

		const buf = fs.readFileSync(fd);
		if (buf.length > MAX_SCRIPT_BYTES) {
			return { ok: false, reason: `script exceeds ${MAX_SCRIPT_BYTES} byte limit` };
		}

		if (opts?.requireExecutableShebang) {
			if ((st.mode & 0o111) === 0) {
				return { ok: false, reason: "direct script does not have execute permission" };
			}
			const shebangErr = validateShebang(buf);
			if (shebangErr) return { ok: false, reason: shebangErr };
		}

		const sha256 = `sha256:${createHash("sha256").update(buf).digest("hex")}` as Sha256Digest;
		return { ok: true, sha256, bytes: buf.length };
	} catch (e) {
		return { ok: false, reason: `failed to read script: ${String(e)}` };
	} finally {
		try {
			fs.closeSync(fd);
		} catch {
			/* ignore close errors */
		}
	}
}

// ---------------------------------------------------------------------------
// Runner grammar & extraction
// ---------------------------------------------------------------------------

function parseRunnerArgs(
	spec: RunnerSpec,
	args: readonly string[],
): { runnerFlags: string[]; rawPath: string; scriptArgs: string[] } | undefined {
	const runnerFlags: string[] = [];
	let i = 0;

	if (spec.requiredSubcommand !== undefined) {
		if (args[i] !== spec.requiredSubcommand) return undefined;
		runnerFlags.push(args[i++]);
	} else if (spec.optionalSubcommand !== undefined && args[i] === spec.optionalSubcommand) {
		runnerFlags.push(args[i++]);
	}

	while (i < args.length) {
		const tok = args[i];
		if (tok.includes(DYN) || tok.includes("\0")) return undefined;
		if (tok === "--") {
			runnerFlags.push("--");
			i++;
			break;
		}
		if (!tok.startsWith("-") || tok === "-") break;
		if (tok.includes("=")) return undefined;

		if (spec.safeSingleFlags.includes(tok)) {
			runnerFlags.push(tok);
			i++;
			continue;
		}
		const pair = spec.safePairs?.find(([flag, val]) => flag === tok && args[i + 1] === val);
		if (pair) {
			runnerFlags.push(pair[0], pair[1]);
			i += 2;
			continue;
		}
		return undefined;
	}

	if (i >= args.length) return undefined;
	const rawPath = args[i];
	if (!rawPath || rawPath === "-" || rawPath.includes(DYN) || rawPath.includes("\0") || rawPath.endsWith("/")) {
		return undefined;
	}
	if (hasDotDot(rawPath)) return undefined;
	if (spec.requireSlashOrTilde && !isSlashPath(rawPath)) return undefined;
	if (spec.requireExtension && !spec.requireExtension.test(rawPath)) return undefined;
	if (spec.rejectUrl && isUrlOperand(rawPath)) return undefined;

	return {
		runnerFlags,
		rawPath,
		scriptArgs: args.slice(i + 1),
	};
}

function validateStoredRunnerFlags(runner: string | null, runnerFlags: readonly string[]): boolean {
	if (runner === null) return runnerFlags.length === 0;
	const spec = runnerSpecFor(runner);
	if (!spec) return false;
	const dummy = "/dummy/script.ts";
	const parsed = parseRunnerArgs(spec, [...runnerFlags, dummy]);
	return parsed !== undefined && parsed.rawPath === dummy && parsed.scriptArgs.length === 0 && arrayEq(parsed.runnerFlags, runnerFlags);
}

/**
 * Compute invocationPath from the exact argv operand the shell passes (without
 * re-expanding `~`, since Walker.word() already expanded unquoted tildes and
 * preserved quoted ones), without dereferencing symlinks at the final basename.
 */
function resolveInvocationPath(rawPath: string, cwd: string | null, env: Env): string | null {
	if (!rawPath || rawPath.includes(DYN) || rawPath.includes("\0") || hasDotDot(rawPath) || rawPath.endsWith("/")) {
		return null;
	}
	const cEnv = canonicalEnv(env);
	if (rawPath.startsWith("/")) {
		let norm = path.posix.normalize(rawPath);
		norm = rebaseAliasPrefix(norm, env.root, cEnv.root);
		norm = rebaseAliasPrefix(norm, env.home, cEnv.home);
		return norm;
	}
	if (cwd === null) return null;
	const baseCwd = physical(cwd) ?? cwd;
	return path.posix.normalize(path.posix.join(baseCwd, rawPath));
}

/**
 * Resolve a shell word (such as a redirect target or path argument) in kernel
 * filesystem order so `..` after a symlink traverses the symlink's real parent
 * rather than being collapsed lexically first. Returns null when dynamic,
 * unresolvable, or crossing a missing/dangling component before `..`.
 */
export function resolveFilesystemPath(rawWord: string, cwd: string | null, env: Env): string | null {
	if (!rawWord || rawWord.includes(DYN) || rawWord.includes("\0")) return null;
	const cEnv = canonicalEnv(env);
	let cur: string;
	if (rawWord.startsWith("/")) {
		cur = "/";
	} else {
		if (cwd === null) return null;
		const baseCwd = physical(cwd);
		if (baseCwd === null) return null;
		cur = baseCwd;
	}
	const segments = rawWord.split("/");
	for (const seg of segments) {
		if (seg === "" || seg === ".") continue;
		if (seg === "..") {
			try {
				cur = fs.realpathSync.native(cur);
			} catch {
				return null;
			}
			cur = path.posix.dirname(cur);
		} else {
			cur = path.posix.join(cur, seg);
		}
	}
	cur = rebaseAliasPrefix(cur, env.root, cEnv.root);
	cur = rebaseAliasPrefix(cur, env.home, cEnv.home);
	return physical(cur);
}

/** Extract path operands (positional or `--flag=value`) that contain `..` segments. */
export function dotDotOperands(args: readonly string[]): string[] {
	const out: string[] = [];
	for (const a of args) {
		let v = a;
		if (a.startsWith("-")) {
			const eq = a.indexOf("=");
			if (eq < 0) continue;
			v = a.slice(eq + 1);
		}
		if (hasDotDot(v)) out.push(v);
	}
	return out;
}

function redirectFileTargets(c: SimpleCommand, env: Env): { op: string; write: boolean; resolved: string | null }[] {
	const out: { op: string; write: boolean; resolved: string | null }[] = [];
	for (const r of c.redirects) {
		if (r.op === "<<" || r.op === "<<-" || r.op === "<<<") continue;
		if (r.target?.startsWith("&")) continue;
		const write = isWriteRedirect(r);
		if (write && (r.target === "/dev/null" || r.target === "/dev/stdout" || r.target === "/dev/stderr")) continue;
		if (r.target === null) {
			out.push({ op: r.op, write, resolved: null });
			continue;
		}
		const redirCwd = r.cwd !== undefined ? r.cwd : c.cwd;
		const resolved = r.word !== undefined ? resolveFilesystemPath(r.word, redirCwd, env) : physical(r.target);
		out.push({ op: r.op, write, resolved });
	}
	return out;
}

/**
 * Extract a local script invocation target from a SimpleCommand, or undefined
 * if the command is not an unambiguous runner/direct script invocation.
 */
export function extractScript(c: SimpleCommand, env: Env): ScriptTarget | undefined {
	if (c.via.length > 0 || !scriptEnvSafe(c)) return undefined;
	if (!c.argv0 || c.argv0.includes(DYN) || c.argv0.includes("\0")) return undefined;

	// Case 1: Standard runner in RUNNER_SPECS
	if (standardProgram(c)) {
		const spec = runnerSpecFor(c.program);
		if (!spec) return undefined;
		const parsed = parseRunnerArgs(spec, c.args);
		if (!parsed) return undefined;
		const invocationPath = resolveInvocationPath(parsed.rawPath, c.cwd, env);
		if (invocationPath === null) return undefined;
		const realPath = physical(invocationPath);
		return {
			runner: c.program,
			rawPath: parsed.rawPath,
			invocationPath,
			path: realPath ?? invocationPath,
			realPath,
			runnerFlags: parsed.runnerFlags,
			scriptArgs: parsed.scriptArgs,
		};
	}

	// Case 2: Direct executable invocation (runner: null)
	if (!isSlashPath(c.argv0) || hasDotDot(c.argv0) || c.argv0.endsWith("/")) return undefined;
	if (PROGRAM_DIRS.some((d) => c.argv0 === `${d}/${c.program}`)) return undefined;
	const invocationPath = resolveInvocationPath(c.argv0, c.cwd, env);
	if (invocationPath === null) return undefined;
	if (PROGRAM_DIRS.some((d) => path.posix.dirname(invocationPath) === d)) return undefined;
	const realPath = physical(invocationPath);

	return {
		runner: null,
		rawPath: c.argv0,
		invocationPath,
		path: realPath ?? invocationPath,
		realPath,
		runnerFlags: [],
		scriptArgs: [...c.args],
	};
}

// ---------------------------------------------------------------------------
// Path policy & eligibility
// ---------------------------------------------------------------------------

function isScratchPathString(p: string, env: Env, cEnv: Env): boolean {
	if (inProject(p, env) || inProject(p, cEnv) || within(p, cEnv.root)) return false;
	const roots = scratchRoots(env);
	const plain = p.replace(/^\/private(?=\/)/, "");
	for (const r of roots) {
		if (within(p, r) || within(plain, r.replace(/^\/private(?=\/)/, ""))) return true;
	}
	return false;
}

/**
 * Policy-only validation of a canonical script path (does not require disk presence,
 * so parseScriptEntry can retain valid pins whose file is temporarily missing).
 */
export function scriptPathPolicy(realPath: string, scope: ScriptScope, env: Env): { ok: true } | { ok: false; reason: string } {
	if (!realPath || !path.posix.isAbsolute(realPath) || realPath.includes("\0") || hasDotDot(realPath) || path.posix.normalize(realPath) !== realPath) {
		return { ok: false, reason: "script path must be a normalized absolute path without '..'" };
	}
	const cEnv = canonicalEnv(env);
	const vol = volumePath(realPath);
	const volEnv: Env = { ...cEnv, home: volumePath(cEnv.home), root: volumePath(cEnv.root) };

	if (isGuardPath(realPath, env) || isGuardPath(realPath, cEnv) || isGuardPath(vol, volEnv)) {
		return { ok: false, reason: "guard policy and pi credential paths cannot be script-allowlisted" };
	}
	if (isSecretPath(realPath, env, true) || isSecretPath(realPath, cEnv, true) || isSecretPath(vol, volEnv, true)) {
		return { ok: false, reason: "secret paths cannot be script-allowlisted" };
	}
	const prot = protectedWrite(realPath, env) ?? protectedWrite(realPath, cEnv) ?? protectedWrite(vol, volEnv);
	if (prot) {
		return { ok: false, reason: `protected path (${prot}) cannot be script-allowlisted` };
	}
	if (PROGRAM_DIRS.some((d) => path.posix.dirname(realPath) === d || path.posix.dirname(vol) === d)) {
		return { ok: false, reason: "system program directory paths cannot be script-allowlisted" };
	}
	if (isScratchPathString(realPath, env, cEnv)) {
		return { ok: false, reason: "scratch directory scripts cannot be allowlisted" };
	}
	if (scope === "project") {
		if (realPath === cEnv.root || !within(realPath, cEnv.root)) {
			return { ok: false, reason: "project-scoped scripts must be strictly inside the project root" };
		}
	}
	return { ok: true };
}

/**
 * Full eligibility check: policy + non-scratch live check + nonblocking fd hash
 * (and executable Form A/B shebang check for direct invocations).
 */
export function scriptEligibility(
	realPath: string,
	scope: ScriptScope,
	env: Env,
	opts?: { requireExecutableShebang?: boolean },
): { ok: true; sha256: Sha256Digest; bytes: number } | { ok: false; reason: string } {
	const policy = scriptPathPolicy(realPath, scope, env);
	if (!policy.ok) return policy;
	if (underScratch(realPath, env)) {
		return { ok: false, reason: "scratch directory scripts cannot be allowlisted" };
	}
	return hashScript(realPath, opts);
}

// ---------------------------------------------------------------------------
// Structural S2 containment
// ---------------------------------------------------------------------------

/**
 * Structural S2 check: every call covered by `candidate` is covered by `shown`.
 */
export function scriptContains(shown: ScriptCandidate, candidate: ScriptCandidate): boolean {
	if (shown.path !== candidate.path) return false;
	if ((shown.invocationPath ?? undefined) !== (candidate.invocationPath ?? undefined)) return false;
	if (shown.runner !== candidate.runner) return false;
	if (!arrayEq(shown.runnerFlags, candidate.runnerFlags)) return false;
	if (shown.sha256 !== candidate.sha256) return false;
	if (candidate.allowArgs && !shown.allowArgs) return false;
	if (!shown.allowArgs) {
		if (candidate.allowArgs) return false;
		if (!arrayEq(shown.exactArgs ?? [], candidate.exactArgs ?? [])) return false;
	}
	if (candidate.net && !shown.net) return false;
	if (shown.pathGlob !== undefined) {
		if (candidate.pathGlob === undefined || !globContains(shown.pathGlob, candidate.pathGlob)) return false;
	}
	return true;
}

// ---------------------------------------------------------------------------
// Matching (V1, V2, V3, V4, V7)
// ---------------------------------------------------------------------------

function entryMatchesTargetIdentity(entry: ScriptEntry, target: ScriptTarget): boolean {
	if (entry.runner !== target.runner) return false;
	if (entry.invocationPath !== undefined && entry.invocationPath === target.invocationPath) return true;
	if (entry.path === target.invocationPath) return true;
	if (target.realPath !== null && entry.path === target.realPath) return true;
	return false;
}

function groupIsPassive(group: readonly SimpleCommand[], env: Env, targetCmd?: SimpleCommand): boolean {
	return group.every((cmd) => {
		if (onlySetsDir(cmd) || tagsOf(cmd, env).has("readonly")) return true;
		if (
			targetCmd &&
			cmd.redirects.length > 0 &&
			cmd.redirects.every((r) =>
				targetCmd.redirects.some(
					(tr) =>
						tr.op === r.op &&
						tr.fd === r.fd &&
						tr.target === r.target &&
						tr.word === r.word &&
						(tr.cwd !== undefined ? tr.cwd : targetCmd.cwd) === (r.cwd !== undefined ? r.cwd : cmd.cwd),
				),
			)
		) {
			return onlySetsDir({ ...cmd, redirects: [] });
		}
		return false;
	});
}

function groupIsBareWait(group: readonly SimpleCommand[]): boolean {
	return group.every((cmd) => cmd.program === "wait" && cmd.args.length === 0 && cmd.redirects.length === 0 && cmd.via.length === 0);
}

export function scriptCallInvalidReason(
	c: SimpleCommand,
	target: ScriptTarget,
	env: Env,
	opts?: {
		entry?: Pick<ScriptEntry, "path" | "invocationPath">;
		parsed?: ParseResult;
		groupIndex?: number;
		allGroups?: readonly SimpleCommand[][];
		pendingMutations?: ReadonlyMap<string, PendingMutation>;
		detachedWriterTainted?: boolean;
	},
): string | undefined {
	if (opts?.parsed?.detached) return "call contains a detached background job";
	if (opts?.detachedWriterTainted) return "a detached background writer ran earlier in this session";
	if (opts?.parsed && !opts.parsed.ok) return "call contains statically unresolvable shell constructs";
	if (c.mayRepeat) return "script runs inside a loop that may execute repeatedly";

	// Self-modifying redirect check: bash opens/truncates output redirects before the runner reads the script (B5/V1).
	const verifiedPaths = new Set<string>();
	for (const p of [target.realPath, target.invocationPath, opts?.entry?.path, opts?.entry?.invocationPath]) {
		if (typeof p === "string") {
			verifiedPaths.add(p);
			const phys = physical(p);
			if (phys !== null) verifiedPaths.add(phys);
		}
	}
	for (const rf of redirectFileTargets(c, env)) {
		if (!rf.write) continue;
		if (rf.resolved === null) {
			return "call has an unresolved write redirect that could modify the script";
		}
		if (verifiedPaths.has(rf.resolved)) {
			return "call redirects output into the verified script itself";
		}
	}

	const allGroups = opts?.allGroups ?? (opts?.parsed ? commandGroups(opts.parsed.commands) : undefined);
	if (allGroups && allGroups.length > 1) {
		const idx = opts?.groupIndex ?? allGroups.findIndex((g) => g.includes(c));
		if (idx < 0) return "could not locate script command group in compound call";
		// Earlier groups in the call
		for (let i = 0; i < idx; i++) {
			if (!groupIsPassive(allGroups[i], env, c)) {
				return "an earlier non-readonly command in the same call could modify the script";
			}
		}
		// Overlapping background jobs before a provable join point (B6, B18 / V4)
		if (c.background) {
			for (let j = 0; j < allGroups.length; j++) {
				if (j === idx) continue;
				if (c.bgEpoch !== undefined && allGroups[j].every((cmd) => cmd.bgEpoch !== undefined && cmd.bgEpoch !== c.bgEpoch)) continue;
				if (!groupIsPassive(allGroups[j], env) && !groupIsBareWait(allGroups[j])) {
					return "a concurrent background or overlapping non-readonly command in the same call could modify the script";
				}
			}
		} else if (opts?.parsed?.hasBackground) {
			for (let j = 0; j < allGroups.length; j++) {
				if (j === idx) continue;
				if (c.bgEpoch !== undefined && allGroups[j].every((cmd) => cmd.bgEpoch !== undefined && cmd.bgEpoch !== c.bgEpoch)) continue;
				if (allGroups[j].some((cmd) => cmd.background) && !groupIsPassive(allGroups[j], env)) {
					return "a concurrent background or overlapping non-readonly command in the same call could modify the script";
				}
			}
		}
		// Concurrent sibling groups in the same pipeline (including compound left-hand stages)
		if (c.pipeId !== undefined) {
			for (let j = 0; j < allGroups.length; j++) {
				if (j === idx) continue;
				if (allGroups[j].some((cmd) => cmd.pipeId === c.pipeId) && !groupIsPassive(allGroups[j], env)) {
					return "a concurrent non-readonly command in the same pipeline could modify the script";
				}
			}
		} else {
			for (let j = idx + 1; j < allGroups.length && allGroups[j].some((cmd) => cmd.piped); j++) {
				if (!groupIsPassive(allGroups[j], env)) {
					return "a concurrent non-readonly command in the same pipeline could modify the script";
				}
			}
		}
	}

	if (opts?.pendingMutations && opts.pendingMutations.size > 0) {
		const targetPaths = [...verifiedPaths];
		for (const mut of opts.pendingMutations.values()) {
			if (mut.kind === "bash") {
				return "a non-readonly bash call is still in flight";
			}
			const mutPaths = [mut.path, physical(mut.path)].filter((p): p is string => p !== null);
			if (mutPaths.some((mp) => targetPaths.some((tp) => within(tp, mp)))) {
				return `a concurrent file mutation to ${mut.path} is still in flight`;
			}
		}
	}

	return undefined;
}

function checkV3CallSafety(c: SimpleCommand, entry: ScriptEntry, target: ScriptTarget, env: Env): boolean {
	if (c.dynamic) return false;
	if (readTargets(c).includes(null)) return false;
	if (!arrayEq(entry.runnerFlags, target.runnerFlags)) return false;
	if (!entry.allowArgs && !arrayEq(entry.exactArgs ?? [], target.scriptArgs)) return false;

	const tags = tagsOf(c, env);
	if (tags.has("privileged") || tags.has("secret-read") || tags.has("runs-written")) return false;
	if (onceOnly(c, tags) !== undefined) return false;
	if (codeBearingWrite(c, env)) return false;
	if (writeTargets(c, env).some((p) => p !== null && protectedWrite(p, env) !== undefined)) return false;
	if (tags.has("net") && !entry.net) return false;

	// Filesystem-order verification of redirect targets before lexical `..` collapse (B5, B7)
	const verifiedPaths = new Set<string>(
		[target.realPath, target.invocationPath, entry.path, entry.invocationPath].filter((p): p is string => typeof p === "string"),
	);
	const redirFiles = redirectFileTargets(c, env);
	for (const rf of redirFiles) {
		if (rf.resolved === null) return false;
		if (rf.write) {
			if (verifiedPaths.has(rf.resolved)) return false;
			if (protectedWrite(rf.resolved, env) !== undefined) return false;
			if (isGuardPath(rf.resolved, env) || isSecretPath(rf.resolved, env, true)) return false;
		} else if (isSecretPath(rf.resolved, env, true)) {
			return false;
		}
	}

	if (entry.pathGlob !== undefined) {
		if (c.cwd === null) return false;
		const cwdReal = physical(c.cwd);
		if (cwdReal === null || !globMatch(entry.pathGlob, cwdReal)) return false;
		for (const rf of redirFiles) {
			if (rf.resolved === null || !globMatch(entry.pathGlob, rf.resolved)) return false;
		}
		// Check any `..`-bearing script path operands in filesystem order as well (B7, B17)
		for (const op of dotDotOperands(target.scriptArgs)) {
			const argReal = resolveFilesystemPath(op, c.cwd, env);
			if (argReal === null || !globMatch(entry.pathGlob, argReal)) return false;
		}
		const touched = [...pathArgs(c, env), ...readTargets(c), ...writeTargets(c, env)];
		for (const p of touched) {
			if (p === null) return false;
			const pReal = physical(p);
			if (pReal === null || !globMatch(entry.pathGlob, pReal)) return false;
		}
	}

	return true;
}

export function matchScript(
	s: Subject,
	entries: readonly ScriptEntry[],
	env: Env,
	opts?: {
		parsed?: ParseResult;
		groupIndex?: number;
		allGroups?: readonly SimpleCommand[][];
		pendingMutations?: ReadonlyMap<string, PendingMutation>;
		detachedWriterTainted?: boolean;
	},
): ScriptMatch {
	if (s.tool !== "bash" || s.host !== undefined) return { status: "none" };
	const c = s.cmd;
	const target = extractScript(c, env);
	if (!target) return { status: "none" };

	const matching = entries.filter((e) => entryMatchesTargetIdentity(e, target));
	if (matching.length === 0) return { status: "none" };

	// Multi-scope precedence: session > project > global > config
	let bestRank = Infinity;
	for (const e of matching) {
		const r = scopeRank(e);
		if (r < bestRank) bestRank = r;
	}
	const winners = matching.filter((e) => scopeRank(e) === bestRank);
	const entry = winners[0];

	// Intra-scope duplicate conflict fails closed
	if (winners.length > 1 || winners.some((w) => w.conflict === true)) {
		return {
			status: "unverifiable",
			entry,
			target,
			reason: `conflicting duplicate script entries in ${entry.source === "config" ? "config" : entry.scope} scope`,
		};
	}

	// Symlink retargeting / broken symlink / regular-file-replaced-by-symlink checks (V1)
	if (target.realPath === null) {
		return {
			status: "unverifiable",
			entry,
			target,
			reason: `script path ${tildePath(target.invocationPath, env)} is a broken or unreadable symlink`,
		};
	}
	if (entry.invocationPath !== undefined) {
		if (target.invocationPath === entry.invocationPath && target.realPath !== entry.path) {
			return {
				status: "unverifiable",
				entry,
				target,
				reason: `symlink ${tildePath(entry.invocationPath, env)} retargeted away from ${tildePath(entry.path, env)}`,
			};
		}
		if (physical(entry.invocationPath) !== entry.path) {
			return {
				status: "unverifiable",
				entry,
				target,
				reason: `pinned symlink ${tildePath(entry.invocationPath, env)} no longer resolves to ${tildePath(entry.path, env)}`,
			};
		}
	} else if (target.invocationPath === entry.path && target.realPath !== entry.path) {
		return {
			status: "unverifiable",
			entry,
			target,
			reason: `${tildePath(entry.path, env)} was replaced with a symlink to ${tildePath(target.realPath, env)}`,
		};
	}

	// Whole-call / pipeline / loop / detached / concurrent mutation checks (V4)
	const v4Err = scriptCallInvalidReason(c, target, env, { ...opts, entry });
	if (v4Err) {
		return { status: "unverifiable", entry, target, reason: v4Err };
	}

	// Policy check
	const policy = scriptPathPolicy(target.realPath, entry.scope, env);
	if (!policy.ok) {
		return { status: "unverifiable", entry, target, reason: policy.reason };
	}

	// Fresh nonblocking fd hash + executable shebang verification (V1, V5)
	const hashed = hashScript(target.realPath, { requireExecutableShebang: entry.runner === null });
	if (!hashed.ok) {
		return { status: "unverifiable", entry, target, reason: hashed.reason };
	}
	if (hashed.sha256 !== entry.sha256) {
		return {
			status: "changed",
			entry,
			expectedSha256: entry.sha256,
			actualSha256: hashed.sha256,
			target,
			reason: `script ${tildePath(entry.path, env)} changed (${shortHash(entry.sha256)} -> ${shortHash(hashed.sha256)})`,
		};
	}

	// Observable call safety & entry bounds (V3)
	if (!checkV3CallSafety(c, entry, target, env)) {
		return { status: "none" };
	}

	return { status: "allow", entry, sha256: hashed.sha256, target };
}

// ---------------------------------------------------------------------------
// Save preparation (V5, V6, V9)
// ---------------------------------------------------------------------------

export function prepareScriptSave(
	scope: ScriptScope,
	candidate: ScriptCandidate,
	c0: Subject,
	env: Env,
): { entry?: ScriptEntry; reason?: string; warnings: string[] } {
	const warnings: string[] = [];
	if (c0.tool !== "bash" || c0.host !== undefined) {
		return { reason: "only local bash script invocations can be script-allowlisted", warnings };
	}
	const remember = gateOf(c0, [], env).rememberable;
	if (!remember.ok) {
		return { reason: `${remember.why}; allow once only`, warnings };
	}
	const target = extractScript(c0.cmd, env);
	if (!target || target.realPath === null) {
		return { reason: "call is not an eligible local script invocation", warnings };
	}
	if (candidate.path !== target.realPath || candidate.runner !== target.runner) {
		return { reason: "S1: script candidate does not match the approved call target", warnings };
	}
	if (!SHA256_RE.test(candidate.sha256)) {
		return { reason: "invalid sha256 digest format", warnings };
	}
	const expectedInvocation = target.invocationPath !== target.realPath ? target.invocationPath : undefined;
	if ((candidate.invocationPath ?? undefined) !== expectedInvocation) {
		return { reason: "script invocation path changed since approval", warnings };
	}

	const elig = scriptEligibility(target.realPath, scope, env, { requireExecutableShebang: target.runner === null });
	if (!elig.ok) {
		return { reason: elig.reason, warnings };
	}
	if (elig.sha256 !== candidate.sha256) {
		return {
			reason: `script checksum changed before save (${shortHash(candidate.sha256)} -> ${shortHash(elig.sha256)})`,
			warnings,
		};
	}

	const physRoot = physical(env.root) ?? env.root;
	let pathGlob = candidate.pathGlob;
	if (scope === "project") {
		const projectGlob = `${physRoot}/**`;
		if (pathGlob !== projectGlob) {
			if (pathGlob !== undefined) warnings.push(`narrowed script pathGlob to ${projectGlob} for project scope`);
			pathGlob = projectGlob;
		}
	}

	const entry: ScriptEntry = {
		path: target.realPath,
		...(expectedInvocation !== undefined ? { invocationPath: expectedInvocation } : {}),
		sha256: elig.sha256,
		runner: target.runner,
		runnerFlags: [...candidate.runnerFlags],
		allowArgs: candidate.allowArgs,
		...(!candidate.allowArgs ? { exactArgs: [...(candidate.exactArgs ?? target.scriptArgs)] } : {}),
		...(pathGlob !== undefined ? { pathGlob } : {}),
		...(candidate.net ? { net: true } : {}),
		scope,
		bytes: elig.bytes,
	};

	const check = matchScript(c0, [entry], env);
	if (check.status !== "allow") {
		const detail = check.status === "changed" || check.status === "unverifiable" ? check.reason : "call not covered";
		return { reason: `S1: script entry does not cover the approved call (${detail})`, warnings };
	}

	return { entry, warnings };
}

// ---------------------------------------------------------------------------
// Lenient persistence parser (V6, V7)
// ---------------------------------------------------------------------------

const KNOWN_SCRIPT_KEYS = new Set([
	"path",
	"invocationPath",
	"sha256",
	"runner",
	"runnerFlags",
	"allowArgs",
	"exactArgs",
	"pathGlob",
	"net",
	"scope",
	"source",
	"conflict",
	"savedAt",
	"hits",
	"lastUsed",
	"approved",
	"bytes",
]);

function resolveStoredPath(raw: string, scope: ScriptScope, env: Env, cEnv: Env): string | null {
	if (!raw || raw.includes("\0") || hasDotDot(raw) || raw.endsWith("/")) return null;
	if (scope === "project") {
		if (raw.startsWith("~/") || raw === "~") {
			const expanded = expandHome(raw, cEnv.home);
			return expanded ? path.posix.normalize(expanded) : null;
		}
		if (raw.startsWith("/")) {
			let norm = path.posix.normalize(raw);
			norm = rebaseAliasPrefix(norm, env.root, cEnv.root);
			return norm;
		}
		return path.posix.normalize(path.posix.join(cEnv.root, raw));
	}
	if (raw.startsWith("~/")) {
		return path.posix.normalize(`${cEnv.home}${raw.slice(1)}`);
	}
	if (!raw.startsWith("/")) return null;
	let norm = path.posix.normalize(raw);
	norm = rebaseAliasPrefix(norm, env.root, cEnv.root);
	norm = rebaseAliasPrefix(norm, env.home, cEnv.home);
	return norm;
}

function resolveStoredGlob(raw: string, env: Env, cEnv: Env): string | null {
	let v = raw.trim().replace(/^<root>/, cEnv.root).replace(/^\$ROOT/, cEnv.root);
	if (!v || v.includes("\0") || hasDotDot(v)) return null;
	if (v === "~" || v.startsWith("~/")) v = cEnv.home + v.slice(1);
	if (!v.startsWith("/")) v = path.posix.join(cEnv.root, v);
	v = rebaseAliasPrefix(v, env.root, cEnv.root);
	if (v.endsWith("/")) v += "**";
	return v;
}

/**
 * Parse a persisted or config script entry leniently: validates schema and
 * path policy, rebases project root-relative paths against physical(env.root),
 * and retains valid pins even when the file is currently missing on disk.
 */
export function parseScriptEntry(
	raw: unknown,
	scope: ScriptScope,
	env: Env,
	source?: "config",
): { entry?: ScriptEntry; warnings: string[] } {
	const warnings: string[] = [];
	if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
		warnings.push("ignored non-object script entry");
		return { warnings };
	}
	const o = raw as Record<string, unknown>;
	for (const k of Object.keys(o)) {
		if (!KNOWN_SCRIPT_KEYS.has(k)) warnings.push(`unknown script key "${k}" ignored`);
	}

	if (typeof o.path !== "string" || !o.path.trim()) {
		warnings.push("script entry missing valid path; ignored");
		return { warnings };
	}
	if (typeof o.sha256 !== "string" || !SHA256_RE.test(o.sha256)) {
		warnings.push("script entry missing valid sha256 digest; ignored");
		return { warnings };
	}
	let runner: string | null;
	if (o.runner === null) {
		runner = null;
	} else if (typeof o.runner === "string" && runnerSpecFor(o.runner)) {
		runner = o.runner;
	} else {
		warnings.push(`unsupported script runner "${String(o.runner)}"; ignored`);
		return { warnings };
	}

	let runnerFlags: string[] = [];
	if (o.runnerFlags !== undefined) {
		if (!Array.isArray(o.runnerFlags) || !o.runnerFlags.every((f): f is string => typeof f === "string")) {
			warnings.push("script runnerFlags must be a list of strings; ignored");
			return { warnings };
		}
		runnerFlags = [...o.runnerFlags];
	}
	if (!validateStoredRunnerFlags(runner, runnerFlags)) {
		warnings.push(`disallowed runnerFlags [${runnerFlags.join(" ")}] for runner ${runner ?? "direct"}; ignored`);
		return { warnings };
	}

	if (typeof o.allowArgs !== "boolean") {
		warnings.push("script allowArgs must be a boolean; ignored");
		return { warnings };
	}
	let exactArgs: string[] | undefined;
	if (!o.allowArgs) {
		if (o.exactArgs === undefined) {
			exactArgs = [];
		} else if (Array.isArray(o.exactArgs) && o.exactArgs.every((a): a is string => typeof a === "string")) {
			exactArgs = [...o.exactArgs];
		} else {
			warnings.push("script exactArgs must be a list of strings; ignored");
			return { warnings };
		}
	}

	const cEnv = canonicalEnv(env);
	const resolvedPath = resolveStoredPath(o.path, scope, env, cEnv);
	if (resolvedPath === null) {
		warnings.push(`invalid script path "${o.path}"; ignored`);
		return { warnings };
	}
	const policy = scriptPathPolicy(resolvedPath, scope, env);
	if (!policy.ok) {
		warnings.push(`script "${o.path}" rejected (${policy.reason})`);
		return { warnings };
	}

	let resolvedInvocation: string | undefined;
	if (o.invocationPath !== undefined) {
		if (typeof o.invocationPath !== "string" || !o.invocationPath.trim()) {
			warnings.push("invalid script invocationPath; ignored");
			return { warnings };
		}
		const inv = resolveStoredPath(o.invocationPath, scope, env, cEnv);
		if (inv === null) {
			warnings.push(`invalid script invocationPath "${o.invocationPath}"; ignored`);
			return { warnings };
		}
		// Never allow invocationPath itself in guard/secret/protected locations
		const invPolicy = scriptPathPolicy(inv, "global", env);
		if (!invPolicy.ok) {
			warnings.push(`script invocationPath "${o.invocationPath}" rejected (${invPolicy.reason})`);
			return { warnings };
		}
		if (inv !== resolvedPath) resolvedInvocation = inv;
	}

	let pathGlob: string | undefined;
	if (scope === "project") {
		const projectGlob = `${cEnv.root}/**`;
		if (typeof o.pathGlob === "string") {
			const g = resolveStoredGlob(o.pathGlob, env, cEnv);
			if (g !== projectGlob) warnings.push(`project script pathGlob normalized to ${projectGlob}`);
		}
		pathGlob = projectGlob;
	} else if (o.pathGlob !== undefined) {
		if (typeof o.pathGlob !== "string") {
			warnings.push("script pathGlob must be a string; ignored");
			return { warnings };
		}
		const g = resolveStoredGlob(o.pathGlob, env, cEnv);
		if (g === null) {
			warnings.push(`invalid script pathGlob "${o.pathGlob}"; ignored`);
			return { warnings };
		}
		pathGlob = g;
	}

	let net: boolean | undefined;
	if (o.net !== undefined) {
		if (typeof o.net === "boolean") {
			if (o.net) net = true;
		} else {
			warnings.push("script net must be a boolean; ignored");
		}
	}

	const entry: ScriptEntry = {
		path: resolvedPath,
		...(resolvedInvocation !== undefined ? { invocationPath: resolvedInvocation } : {}),
		sha256: o.sha256 as Sha256Digest,
		runner,
		runnerFlags,
		allowArgs: o.allowArgs,
		...(!o.allowArgs ? { exactArgs } : {}),
		...(pathGlob !== undefined ? { pathGlob } : {}),
		...(net ? { net: true } : {}),
		scope,
		...(source ? { source } : {}),
		...(typeof o.savedAt === "string" ? { savedAt: o.savedAt } : {}),
		...(typeof o.hits === "number" && Number.isInteger(o.hits) && o.hits >= 0 ? { hits: o.hits } : {}),
		...(typeof o.lastUsed === "string" ? { lastUsed: o.lastUsed } : {}),
		...(typeof o.approved === "string" ? { approved: o.approved } : {}),
		...(typeof o.bytes === "number" && Number.isInteger(o.bytes) && o.bytes >= 0 ? { bytes: o.bytes } : {}),
	};

	return { entry, warnings };
}

// ---------------------------------------------------------------------------
// Disk status inspection & display formatting
// ---------------------------------------------------------------------------

function safeLstat(p: string): { ok: true; stat: fs.Stats | undefined } | { ok: false; reason: string } {
	try {
		return { ok: true, stat: fs.lstatSync(p, { throwIfNoEntry: false }) };
	} catch (err) {
		const code = (err as NodeJS.ErrnoException).code;
		if (code === "ENOTDIR") return { ok: false, reason: "parent path is not a directory" };
		if (code === "EACCES" || code === "EPERM") return { ok: false, reason: "script path is not accessible" };
		return { ok: false, reason: `cannot inspect script path (${code ?? String(err)})` };
	}
}

export function inspectScriptEntry(entry: ScriptEntry, env: Env): ScriptDiskStatus {
	if (entry.conflict) {
		return { status: "unverifiable", reason: "conflicting duplicate entries in the same scope" };
	}
	if (entry.invocationPath !== undefined) {
		const invRes = safeLstat(entry.invocationPath);
		if (!invRes.ok) {
			return { status: "unverifiable", reason: invRes.reason };
		}
		if (!invRes.stat) {
			return { status: "missing", reason: `symlink ${tildePath(entry.invocationPath, env)} does not exist` };
		}
		const resolved = physical(entry.invocationPath);
		if (resolved === null) {
			return { status: "unverifiable", reason: `broken symlink at ${tildePath(entry.invocationPath, env)}` };
		}
		if (resolved !== entry.path) {
			return { status: "unverifiable", reason: `symlink retargeted to ${tildePath(resolved, env)}` };
		}
	}
	const lstRes = safeLstat(entry.path);
	if (!lstRes.ok) {
		return { status: "unverifiable", reason: lstRes.reason };
	}
	if (!lstRes.stat) {
		return { status: "missing", reason: "script file does not exist" };
	}
	if (lstRes.stat.isSymbolicLink()) {
		return { status: "unverifiable", reason: "script path is now a symlink" };
	}
	const policy = scriptPathPolicy(entry.path, entry.scope, env);
	if (!policy.ok) {
		return { status: "unverifiable", reason: policy.reason };
	}
	const hashed = hashScript(entry.path, { requireExecutableShebang: entry.runner === null });
	if (!hashed.ok) {
		if (hashed.reason === "script file does not exist") {
			return { status: "missing", reason: hashed.reason };
		}
		return { status: "unverifiable", reason: hashed.reason };
	}
	if (hashed.sha256 !== entry.sha256) {
		return {
			status: "changed",
			actualSha256: hashed.sha256,
			reason: `expected ${shortHash(entry.sha256)}, got ${shortHash(hashed.sha256)}`,
		};
	}
	return { status: "ok", actualSha256: hashed.sha256 };
}

export function shortHash(sha256: Sha256Digest): string {
	return sha256.slice(0, "sha256:".length + 8);
}

export function describeScript(
	entry: Pick<ScriptEntry, "path" | "invocationPath" | "runner" | "runnerFlags" | "allowArgs" | "exactArgs" | "net" | "pathGlob">,
	env: Env,
): string {
	const displayPath = tildePath(entry.invocationPath ?? entry.path, env);
	const head = entry.runner ? [entry.runner, ...entry.runnerFlags, displayPath].join(" ") : displayPath;
	const args = entry.allowArgs ? " …" : entry.exactArgs?.length ? ` ${entry.exactArgs.join(" ")}` : "";
	const net = entry.net ? " +network" : "";
	return `${head}${args}${net}`;
}
