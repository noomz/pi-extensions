/**
 * Effect table for simple commands: which paths a command touches and which
 * risk tags it carries. Sound only over this table; unknown programs get no
 * special tags beyond what their arguments and redirects show.
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { commandLookup, DYN, expandHome, isWriteRedirect, resolveIn, type SimpleCommand, TART_VM } from "./parse.ts";
import type { CodeBearingSnapshot } from "./code-bearing.ts";
import type { TrustedDir } from "./trusted-dirs.ts";

export interface Env {
	codeBearingSnapshot?: CodeBearingSnapshot;
	trustedDirs?: (env: Env) => TrustedDir[];
	/** Secret or third-party input suspended automatic file trust for this call. */
	fileTrustDisabled?: boolean;
	gnupgHome?: string;
	/** Local guard environment by default. Remote subjects have no local credential locations. */
	credentialEnv?: NodeJS.ProcessEnv;
	xdgConfigHome?: string;
	/** Project root (absolute, no trailing slash). */
	root: string;
	home: string;
	/** Scratch dirs as real paths. Unset means /tmp and $TMPDIR here; a remote host has none. */
	scratch?: string[];
	/** Real paths of scratch files this session wrote, added by the trace monitor after each write ran. */
	written?: Set<string>;
	/** The session may have written under scratch (set by the trace monitor): see runsWritten. */
	scratchTainted?: boolean;
	/** Cwd copies grouped by command. A writer taints other commands and its own later iterations. */
	callWriters?: SimpleCommand[][];
	/** A word of the call being judged that may name a scratch path: it exposes every command in it but a pure reader. */
	callNames?: string;
	/** The project's other git worktrees as its git dir lists them, read at session start and after a git worktree call ran. */
	worktrees?: string[];
	/** The worktrees that are still the project's, checked again for the call being judged (see liveRoots), in each spelling. */
	roots?: string[];
	/**
	 * SPEC-boundary I.boundary (T22, Seatbelt only): the session's folders from its Boundary, in each spelling. When set,
	 * the project is exactly these (inProject, the box's roots), and env.roots is set from them once and never refreshed.
	 */
	boundaryFolders?: string[];
	/** The dirs on $PATH: a root may never be or hold one, or a committed file would run as a tool. */
	pathDirs?: string[];
	/** The shell inherits a non-empty CDPATH, so a relative cd may land in another tree. */
	cdpath: boolean;
}

export type Tag =
	| "net" // talks to the network
	| "push" // git push
	| "publish" // package/registry publish
	| "privileged" // sudo/doas/su
	| "write-outside" // writes outside the project root (or to an unknown place)
	| "secret-read" // references a secret-ish path
	| "inline-code" // interpreter with code in an argument (python -c, node -e)
	| "remote-exec" // runs a command on another machine or in a container (ssh host cmd, docker exec)
	| "destructive" // rm -r, git reset --hard, git clean -f ...
	| "scratch-write" // reads like "readonly", but writes data files in a scratch dir (output redirects, tee)
	| "runs-written" // may run, or hand to a program, a scratch file the agent wrote and no one has seen
	| "readonly"; // provably read-only and in-project

export function within(p: string, root: string): boolean {
	return p === root || p.startsWith(root.endsWith("/") ? root : `${root}/`);
}

/** p is in the project or in one of its own worktrees that passed the last check (Env.roots). */
export function inProject(p: string, env: Env): boolean {
	if (env.boundaryFolders) return env.boundaryFolders.some((r) => within(p, r));
	return within(p, env.root) || (env.roots ?? []).some((r) => within(p, r));
}

/**
 * p as the file system resolves it: the real path of its deepest existing ancestor (links followed, APFS case
 * folded), then the rest as written. Null when a component is a dangling link or cannot be read, since writing
 * through a dangling link creates its target.
 */
export function physical(p: string): string | null {
	if (pathMemo) return physicalMemo(p, pathMemo);
	const tail: string[] = [];
	for (let head = p; ; head = path.posix.dirname(head)) {
		try {
			return path.posix.join(fs.realpathSync.native(head), ...tail);
		} catch (e) {
			if ((e as NodeJS.ErrnoException).code !== "ENOENT" || head === "/") return null;
			if (fs.lstatSync(head, { throwIfNoEntry: false })) return null;
			tail.unshift(path.posix.basename(head));
		}
	}
}

/** withPathCache's memo: each path's lstat outcome and each existing path's real path. */
let pathMemo: { lstat: Map<string, "found" | "missing" | "error">; real: Map<string, string | null> } | undefined;

/**
 * Codex review 2, C12: runs fn (synchronous) with physical() memoized, so one reader call's filter and monitor resolve
 * each path and each folder once. A missing leaf costs one lstat, not a realpath; an existing folder one realpath.
 */
export function withPathCache<T>(fn: () => T): T {
	if (pathMemo) return fn();
	pathMemo = { lstat: new Map(), real: new Map() };
	try {
		return fn();
	} finally {
		pathMemo = undefined;
	}
}

/** physical() through the memo: the same answer, the deepest existing ancestor found by lstat first. */
function physicalMemo(p: string, m: NonNullable<typeof pathMemo>): string | null {
	const tail: string[] = [];
	for (let head = p; ; head = path.posix.dirname(head)) {
		let st = m.lstat.get(head);
		if (st === undefined) {
			try {
				fs.lstatSync(head);
				st = "found";
			} catch (e) {
				st = (e as NodeJS.ErrnoException).code === "ENOENT" ? "missing" : "error";
			}
			m.lstat.set(head, st);
		}
		if (st === "error") return null;
		if (st === "missing") {
			if (head === "/") return null;
			tail.unshift(path.posix.basename(head));
			continue;
		}
		let real = m.real.get(head);
		if (real === undefined) {
			// A dangling link (ENOENT here) or any other failure: null, as physical() returns.
			try {
				real = fs.realpathSync.native(head);
			} catch {
				real = null;
			}
			m.real.set(head, real);
		}
		return real === null ? null : path.posix.join(real, ...tail);
	}
}

/** Real paths of /tmp and $TMPDIR, read once: both exist for the life of the process. */
let localScratch: string[] | undefined;
/** Real paths of project roots, read once per root. */
const projectReal = new Map<string, string | null>();

/** The scratch dirs as real paths. A dir at or above home is never scratch. */
export function scratchRoots(env: Env): string[] {
	if (env.scratch) return env.scratch;
	localScratch ??= [...new Set(["/tmp", os.tmpdir()].map(physical).filter((d): d is string => d !== null))];
	return localScratch.filter((d) => !within(env.home, d));
}

/** The scratch root holding p, by its real path, when p is outside the project. */
function scratchRootOf(p: string, real: string, env: Env): string | undefined {
	if (inProject(p, env) || inProject(real, env)) return undefined;
	if (!projectReal.has(env.root)) projectReal.set(env.root, physical(env.root));
	const project = projectReal.get(env.root) ?? null;
	if (project !== null && within(real, project)) return undefined;
	return scratchRoots(env).find((r) => within(real, r));
}

/** p is physically in a scratch dir outside the project, or is a dangling link we cannot place. */
export function underScratch(p: string, env: Env): boolean {
	if (inProject(p, env)) return false;
	const real = physical(p);
	return real === null || scratchRootOf(p, real, env) !== undefined;
}

/** The git dir shared by every worktree of the repo at dir, as a real path, or null when dir holds no repo. */
function commonDir(dir: string): string | null {
	const dotgit = `${dir}/.git`;
	if (fs.statSync(dotgit, { throwIfNoEntry: false })?.isDirectory()) return physical(dotgit);
	const admin = gitfileDir(dir);
	const common = admin === null ? undefined : readTrimmed(`${admin}/commondir`);
	return admin === null || common === undefined ? null : physical(path.posix.resolve(admin, common));
}

/** The admin dir a worktree's .git file points at, or null when dir has no such file. */
function gitfileDir(dir: string): string | null {
	const m = /^gitdir: (.+)$/.exec(readTrimmed(`${dir}/.git`) ?? "");
	return m ? path.posix.resolve(dir, m[1]) : null;
}

function readTrimmed(p: string): string | undefined {
	try {
		return fs.readFileSync(p, "utf8").trim();
	} catch {
		return undefined;
	}
}

/**
 * The dirs of a $PATH value that sh and bash search, in written and real spelling: absolute ones, and entries starting with `~` or `~<own name>`,
 * which they read as home. Keep cwd-dependent spellings so folder trust can refuse them.
 */
export function pathDirsOf(value: string | undefined, home: string, username = os.userInfo().username): string[] {
	const entries = (value?.split(":") ?? [])
		.map((d) => (d === `~${username}` || d.startsWith(`~${username}/`) ? "~" + d.slice(username.length + 1) : d))
		.map((d) => (d === "~" || d.startsWith("~/") ? home + d.slice(1) : d));
	const dirs = entries
		.filter((d) => d.startsWith("/"))
		.map((d) => d.replace(/\/+$/, "") || "/");
	return [...new Set([...entries.filter((d) => !path.isAbsolute(d) && !d.startsWith("~")), ...dirs.flatMap((d) => [d, physical(d) ?? d])])];
}

/** The other worktrees of the repo at root, as its git dir lists them: linked ones, and the main one when root is linked. */
export function worktreesOf(root: string): string[] {
	const common = commonDir(root);
	if (common === null) return [];
	let names: string[] = [];
	try {
		names = fs.readdirSync(`${common}/worktrees`);
	} catch {}
	const out = names.flatMap((n) => {
		const admin = `${common}/worktrees/${n}`;
		const g = readTrimmed(`${admin}/gitdir`);
		return g?.endsWith("/.git") ? [path.posix.dirname(path.posix.resolve(admin, g))] : [];
	});
	if (path.posix.basename(common) === ".git") out.push(path.posix.dirname(common));
	const self = physical(root);
	return out.filter((d) => physical(d) !== self);
}

/**
 * real (a real path) may never count as the project's: at or above home, a secret, guard or system dir (scratch
 * aside), inside a dot dir or ~/Library, where tools read files as config or run them, or a dir on $PATH or above
 * one, even one that does not exist yet.
 */
export function offLimitsRoot(real: string, env: Env): boolean {
	if (isSecretPath(real, env) || isGuardPath(real, env)) return true;
	if ((env.pathDirs ?? []).some((d) => within(d, real))) return true;
	if (isSystemPath(real) && !["/private/tmp", "/private/var/folders"].some((r) => within(real, r))) return true;
	return [...new Set([env.home, physical(env.home) ?? env.home])].some((home) => {
		if (within(home, real)) return true;
		if (!within(real, home)) return false;
		const rel = real.slice(home.length + 1).split("/");
		return rel[0] === "Library" || rel.some((part) => part.startsWith("."));
	});
}

/**
 * The listed worktrees that are still the project's, in each spelling (/private/tmp and /tmp). A root is never
 * off limits (see offLimitsRoot), never at or above the project, and never one that holds a file the session wrote
 * as scratch, which could then run as the project's. A linked root's .git file must point at an admin dir of the
 * project's git dir that points back at it; the main checkout's .git dir must be that git dir.
 */
export function liveRoots(env: Env): string[] {
	if (!env.worktrees?.length) return [];
	const common = commonDir(env.root);
	if (common === null) return [];
	const project = physical(env.root) ?? env.root;
	const out: string[] = [];
	for (const w of env.worktrees) {
		const real = physical(w);
		if (real === null || within(env.root, real) || within(project, real) || offLimitsRoot(real, env)) continue;
		if ([...(env.written ?? [])].some((f) => within(f, real))) continue;
		if (!ownWorktree(real, common)) continue;
		out.push(real, real.replace(/^\/private(?=\/)/, ""), w);
	}
	return [...new Set(out)];
}

/** real is a worktree of the repo whose git dir is common: the main checkout, or a linked one whose admin dir points back. */
function ownWorktree(real: string, common: string): boolean {
	if (fs.lstatSync(`${real}/.git`, { throwIfNoEntry: false })?.isDirectory()) return physical(`${real}/.git`) === common;
	const admin = gitfileDir(real);
	if (admin === null || !within(admin, `${common}/worktrees`)) return false;
	const common2 = readTrimmed(`${admin}/commondir`);
	const back = readTrimmed(`${admin}/gitdir`);
	return common2 !== undefined && back !== undefined && physical(path.posix.resolve(admin, common2)) === common && physical(path.posix.resolve(admin, back)) === `${real}/.git`;
}

/**
 * c adds a worktree of the project with no card: `git worktree add <dir> [commit]` with at most -b or --detach, run
 * plainly in the project, into a dir that does not exist yet, is not off limits, and whose parent is a scratch root or
 * the project's parent strictly below home. Never home itself, so a repo directly under ~ asks. The commit, if any,
 * is HEAD or a local branch: FETCH_HEAD, remote refs, tags and SHAs can hold code nobody here wrote.
 */
export function freshWorktree(c: SimpleCommand, env: Env): boolean {
	if (c.program !== "git" || c.dynamic || c.via.length || c.assigns.length || c.envSet.length || gitGlobals(c).length || c.cwd === null || !inProject(c.cwd, env)) return false;
	if (!standardProgram(c) || redirectTargets(c).length > 0) return false;
	const add = worktreeAdd(c);
	if (add === undefined || add.rest.length > 1 || !add.opts.every((o) => o === "-b" || o === "--detach")) return false;
	if (add.rest.length === 1 && add.rest[0] !== "HEAD" && !localBranch(add.rest[0], env.root)) return false;
	const dir = resolveIn(c.cwd, add.dir, env.home);
	if (dir === null || path.posix.basename(dir).startsWith(".") || fs.lstatSync(dir, { throwIfNoEntry: false })) return false;
	const parent = physical(path.posix.dirname(dir));
	if (parent === null || !fs.statSync(parent, { throwIfNoEntry: false })?.isDirectory()) return false;
	if (offLimitsRoot(`${parent}/${path.posix.basename(dir)}`, env)) return false;
	const home = physical(env.home) ?? env.home;
	const beside = path.posix.dirname(physical(env.root) ?? env.root);
	return scratchRoots(env).includes(parent) || (parent === beside && parent !== home && within(parent, home));
}

/**
 * name resolves to refs/heads/name in the repo at root and to nothing git would pick first: no file of that name in
 * the git dirs, no refs/name and no tag. A full SHA, or a name git cannot hold as a branch, is not one.
 */
function localBranch(name: string, root: string): boolean {
	if (!/^\w[\w./-]*$/.test(name) || /\.\.|\/\/|\/\.|\.lock$|[/.]$/.test(name) || /^[0-9a-f]{40}([0-9a-f]{24})?$/i.test(name)) return false;
	const common = commonDir(root);
	if (common === null) return false;
	const own = gitfileDir(root) ?? common;
	const packed = readTrimmed(`${common}/packed-refs`)?.split("\n").map((l) => l.split(" ")[1]) ?? [];
	const has = (ref: string) => packed.includes(ref) || !!fs.statSync(`${common}/${ref}`, { throwIfNoEntry: false })?.isFile();
	return !fs.existsSync(`${own}/${name}`) && !fs.existsSync(`${common}/${name}`) && !has(`refs/${name}`) && !has(`refs/tags/${name}`) && has(`refs/heads/${name}`);
}

/** Spellings of the scratch dirs: a write must name one before its real path is read, so a link from elsewhere into scratch still asks. */
const SCRATCH_SPELLINGS = ["/tmp", "/private/tmp", os.tmpdir(), `/private${os.tmpdir()}`];

function spelledScratch(p: string): boolean {
	return SCRATCH_SPELLINGS.some((d) => within(p.toLowerCase(), d.toLowerCase()));
}

/**
 * Names in a scratch root that another program reads as code or config, refused even before they exist: xcrun picks
 * the git and clang that run from xcrun_db, V8 loads node-compile-cache, jest its haste cache, tsx its transpile cache, Kerberos its tickets.
 */
const SCRATCH_RESERVED = [/^xcrun_db/, /^node-compile-cache(\/|$)/, /^jest_\w+(\/|$)/, /^krb5cc_/, /^tsx-/];

/**
 * p is a place in a scratch dir where data may land: spelled under one and physically below a scratch root and outside
 * the project, not a secret, not a file hard-linked elsewhere, and with no dot component below the root (.git, .husky,
 * .envrc: files a tool there reads as config or runs). Returns its real path.
 */
export function scratchPlace(p: string, env: Env): string | undefined {
	if (inProject(p, env) || !spelledScratch(p)) return undefined;
	const real = physical(p);
	const root = real === null ? undefined : scratchRootOf(p, real, env);
	if (real === null || root === undefined || real === root || isSecretPath(real, env)) return undefined;
	const rel = real.slice(root.length + 1);
	if (rel.split("/").some((part) => part.startsWith(".")) || SCRATCH_RESERVED.some((re) => re.test(rel))) return undefined;
	const st = fs.statSync(real, { throwIfNoEntry: false });
	return st?.isFile() && st.nlink > 1 ? undefined : real;
}

/** The dirs above real that do not exist yet, outermost first: what a write that makes its parent dirs creates. */
export function missingDirs(real: string): string[] {
	const out: string[] = [];
	for (let d = path.posix.dirname(real); !fs.lstatSync(d, { throwIfNoEntry: false }); d = path.posix.dirname(d)) out.unshift(d);
	return out;
}

/**
 * A write to p needs no card: a scratch place this session wrote, or a new file whose dir is a scratch root or one this
 * session made. makesDirs: the write creates missing parent dirs (pi's write tool), so the deepest existing one counts.
 * Any other file or dir in scratch may be another program's (a SQLite -wal, the V8 code cache, an agent's task output).
 */
export function scratchFile(p: string, env: Env, makesDirs = false): boolean {
	const real = scratchPlace(p, env);
	if (real === undefined) return false;
	if (fs.lstatSync(real, { throwIfNoEntry: false })) return env.written?.has(real) === true;
	const dir = path.posix.dirname((makesDirs ? missingDirs(real)[0] : undefined) ?? real);
	if (fs.statSync(dir, { throwIfNoEntry: false })?.isDirectory() !== true) return false;
	return scratchRoots(env).includes(dir) || env.written?.has(dir) === true;
}

export const SECRET_BASENAME = [
	/^\.env(\.(?!example$|sample$|template$)[\w.-]+)?$/,
	/^id_(rsa|dsa|ecdsa|ed25519)(?!.*\.pub$)/,
	/\.(pem|key|p12|pfx|jks|keystore)$/,
	/^\.?credentials(\.json)?$/,
	/^\.netrc$/,
	/^\.pgpass$/,
	/^\.npmrc$/,
	/^\.pypirc$/,
	/^auth\.json$/,
	/^secrets?\.(json|ya?ml|toml|env)$/,
	/^\.git-credentials$/,
	/^service[-_]account.*\.json$/,
];
/**
 * Relative to home: credential files no basename pattern matches, and the credential entries of the box's hidden files
 * (SPEC-boundary I.never, V37 at T21). Never read: hidden in the box, refused to the readers, secret for the monitor.
 */
export const CREDENTIAL_PATHS: readonly string[] = [
	".cargo/credentials.toml", ".config/rclone/rclone.conf", ".config/gws/client_secret.json", "Library/Preferences/.wrangler/config/default.toml", ".azure",
	".git-credentials", ".claude/.credentials.json", ".gemini/oauth_creds.json", ".codex/auth.json", ".local/share/opencode/auth.json", ".netrc",
];

/**
 * On darwin APFS folds case and Unicode form, more than NFC plus lowercase does ("ſ" opens "s", review F10): names compare
 * by NFKC, then upper, then lower case there, which folds at least as much (as src/code-bearing.ts protectedRel keys names).
 */
const foldNames = process.platform === "darwin";
export const apfsKey = (p: string) => p.normalize("NFKC").toUpperCase().toLowerCase();
/**
 * Codex review 2, C2: macOS mounts the data volume at / and at /System/Volumes/Data (as hardDenyFile reads it), so a
 * path in the second spelling is compared in the first. Elsewhere p as it is.
 */
export const volumeAlias = (p: string) => (foldNames && /^\/system\/volumes\/data(\/|$)/i.test(p) ? p.slice("/System/Volumes/Data".length) || "/" : p);
export const foldName = (p: string) => (foldNames ? apfsKey(volumeAlias(p)) : p);
/** Each home's CREDENTIAL_PATHS entries, under home as spelled and as resolved, folded. Read once per home. */
const credentialEntries = new Map<string, string[]>();

/**
 * p is at or under a CREDENTIAL_PATHS entry of home (env.home, else os.homedir()), as the entry is spelled under home or
 * its real path, or as it resolves: a linked entry's target, a dangling one's destination (Codex review 2, C5; from the
 * per-home inventory, read again when a link on the entry's chain changes). On darwin the comparison folds case whatever
 * the caller asks: physical() folds only the part of a path that exists, so ~/.CARGO/credentials.toml keeps its spelling
 * when .cargo is absent, while APFS would open .cargo.
 */
export function credentialPath(p: string, env?: Env): boolean {
	const home = env?.home ?? os.homedir();
	let entries = credentialEntries.get(home);
	if (!entries) {
		const homes = [...new Set([home, physical(home) ?? home])];
		entries = homes.flatMap((h) => CREDENTIAL_PATHS.map((e) => foldName(path.posix.join(h, e))));
		credentialEntries.set(home, entries);
	}
	const q = foldName(p);
	return entries.some((e) => within(q, e)) || credentialTargets(home).some((e) => within(q, e));
}

/**
 * The credential inventory of home, checked against its mtimes once per synchronous turn: isSecretPath runs for every
 * path of every command, and a stat under an automounted /home costs milliseconds. The next tool call, a later turn,
 * reads it again.
 */
let credentialTurn: Map<string, string[]> | undefined;
function credentialTargets(home: string): string[] {
	if (!credentialTurn) {
		credentialTurn = new Map();
		queueMicrotask(() => {
			credentialTurn = undefined;
		});
	}
	let entries = credentialTurn.get(home);
	if (!entries) {
		entries = inventory("credential", CREDENTIAL_PATHS, { home });
		credentialTurn.set(home, entries);
	}
	return entries;
}

export const SECRET_DIRS = ["/.ssh/", "/.aws/", "/.gnupg/", "/.config/gcloud/", "/.kube/", "/.docker/"];
/** Files in ~/.ssh that hold no credentials: host aliases, host keys, public keys. */
const SSH_PUBLIC = /^(config|known_hosts(\.old)?|authorized_keys|.+\.pub)$/;

export const credentialFiles = ["AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "GOOGLE_APPLICATION_CREDENTIALS", "NETRC", "PGPASSFILE"];
export const credentialDirs = ["DOCKER_CONFIG", "AZURE_CONFIG_DIR", "GH_CONFIG_DIR", "GNUPGHOME"];

/**
 * Where a write through the dangling link at or above p would land: the missing target, resolved as far as it exists.
 * undefined when nothing on p's path is a dangling link.
 */
export function destination(p: string): string | undefined {
	const tail: string[] = [];
	for (let a = p; a !== path.dirname(a); a = path.dirname(a)) {
		let link: boolean;
		try {
			link = fs.lstatSync(a, { throwIfNoEntry: false })?.isSymbolicLink() === true;
		} catch {
			// ENOTDIR (a path through a file), ENAMETOOLONG, EACCES: no link there to follow.
			return undefined;
		}
		if (link && physical(a) === null) {
			let cur = a;
			for (let hops = 0; hops < 40; hops++) {
				let to: string;
				try {
					to = fs.readlinkSync(cur);
				} catch {
					return undefined;
				}
				const next = path.resolve(path.dirname(cur), to);
				const r = physical(next);
				if (r !== null) return path.join(r, ...tail);
				const dir = physical(path.dirname(next));
				if (dir === null) return path.join(next, ...tail);
				cur = path.join(dir, path.basename(next));
			}
			return undefined;
		}
		tail.unshift(path.basename(a));
	}
	return undefined;
}

/** p as spelled, as the file system resolves it, or, through a dangling link, the file a write would create. */
export function spellings(p: string): string[] {
	const r = physical(p);
	const d = r === null ? destination(p) : undefined;
	return [...new Set([p, ...(r !== null ? [r] : d !== undefined ? [d] : [])])];
}

const unique = (xs: string[]) => [...new Set(xs)];

/**
 * Every dir a resolution of p walks through, each hop of each link included: a link added, removed or retargeted on that
 * chain, or a missing name created, changes one of their mtimes.
 */
function chainDirs(p: string, out: Set<string>): void {
	let parts = p.split("/").filter(Boolean);
	let cur = "/";
	for (let hops = 0; parts.length && hops < 40; ) {
		const name = parts.shift() as string;
		if (name === ".") continue;
		if (name === "..") {
			cur = path.dirname(cur);
			continue;
		}
		out.add(cur);
		const next = path.join(cur, name);
		let st: fs.Stats | undefined;
		let to = "";
		try {
			st = fs.lstatSync(next, { throwIfNoEntry: false });
			if (st?.isSymbolicLink()) to = fs.readlinkSync(next);
		} catch {
			return;
		}
		if (!st) return;
		if (st.isSymbolicLink()) {
			hops++;
			parts = [...to.split("/").filter(Boolean), ...parts];
			if (to.startsWith("/")) cur = "/";
			continue;
		}
		cur = next;
	}
}

/** Per list and home: the dirs whose mtimes are the key, the key, and the folded entries read under it. */
const inventories = new Map<string, { dirs: string[]; key: string; entries: string[] }>();

/**
 * stat or lstat of p, undefined when it cannot be read: ENOENT, and also ENOTDIR (a parent is a file), EACCES and ELOOP
 * (Gemini review G7). A caller treats it as absent; the lists keep their entries as spelled, so that stays conservative.
 */
export function statOf(p: string, link = false): fs.Stats | undefined {
	try {
		return link ? fs.lstatSync(p, { throwIfNoEntry: false }) : fs.statSync(p, { throwIfNoEntry: false });
	} catch {
		return undefined;
	}
}
const isDir = (d: string) => statOf(d)?.isDirectory() === true;
const mtimes = (dirs: string[]) => dirs.map((d) => statOf(d)?.mtimeMs ?? -1).join(",");

/**
 * list's entries under env.home, each spelled and resolved (a dangling link: the file it would create), folded
 * (foldName). Read again when a tracked dir changed: home, the dirs between home and each entry, and every dir the
 * resolution of an entry that is or passes through a link walks through, so a link retargeted further along its chain
 * is seen too (review F12). Edit and write checks call this on every subject.
 */
export function inventory(name: string, list: readonly string[], env: { home: string }): string[] {
	const id = `${name}\0${env.home}`;
	const c = inventories.get(id);
	if (c && c.key === mtimes(c.dirs)) return c.entries;
	const home = physical(env.home) ?? env.home;
	if (!isDir(env.home)) {
		// A home that does not exist (a test's): every entry is absent, so physical() of each is home resolved plus the
		// entry, and only home appearing changes that. Skips a walk per entry (slow under an automounted /home).
		const entries = unique(list.flatMap((e) => [path.join(env.home, e), path.join(home, e)]).map(foldName));
		inventories.set(id, { dirs: [env.home], key: mtimes([env.home]), entries });
		return entries;
	}
	const dirs = new Set([env.home]);
	const linked: string[] = [];
	for (const e of list) {
		const parts = e.split("/");
		for (let i = 1; i < parts.length; i++) dirs.add(path.join(env.home, ...parts.slice(0, i)));
		const h = path.join(env.home, e);
		if (physical(h) !== path.join(home, e)) {
			linked.push(h);
			chainDirs(h, dirs);
		}
	}
	// The key is read before the entries: a change after it shows as a new key on the next call.
	const tracked = [...dirs];
	const key = mtimes(tracked);
	const entries = unique(list.flatMap((e) => spellings(path.join(env.home, e))).map(foldName));
	inventories.set(id, { dirs: tracked, key, entries });
	return entries;
}

/** A configured credential location (Codex review 2, C1, C5): a file, or a dir whose whole tree is credential. */
export interface ConfiguredCredential {
	directory: boolean;
	/** The location as written (made absolute), its lexical form, and where the OS opens each: links followed before "..", or a dangling link's destination. */
	places: string[];
}

/**
 * The configured credential locations: credentialFiles, each KUBECONFIG entry, credentialDirs and GNUPGHOME. A relative
 * one is read against pi's cwd and the project root, a value with newlines whole and by line. Codex review 2, C1: the
 * written spelling is resolved by realpath as the OS opens it, so a link followed by ".." lands where the OS lands;
 * path.resolve() first would drop the link. Gemini review G8: names compare folded on darwin (an absent ./creds/aws is
 * opened as ./creds/AWS), and a dangling configured link names the file a write through it would create.
 */
export function configuredCredentials(env?: Env, vars: NodeJS.ProcessEnv = env?.credentialEnv ?? process.env): ConfiguredCredential[] {
	const home = env?.home ?? os.homedir();
	const out: ConfiguredCredential[] = [];
	const add = (location: string | undefined, directory: boolean) => {
		if (!location) return;
		for (const one of new Set([location, ...location.split("\n")])) {
			const expanded = expandHome(one, home);
			if (!expanded) continue;
			const dirs = path.isAbsolute(expanded) ? [""] : [...new Set([process.cwd(), env?.root ?? process.cwd()])];
			for (const dir of dirs) {
				const written = dir ? `${dir}/${expanded}` : expanded;
				const lexical = path.resolve(written);
				const opened = [...new Set([written, lexical])].map((x) => physical(x) ?? destination(x)).filter((x): x is string => x !== undefined);
				out.push({ directory, places: [...new Set([written, lexical, ...opened])] });
			}
		}
	};
	for (const key of credentialFiles) add(vars[key], false);
	for (const file of vars.KUBECONFIG?.split(path.delimiter) ?? []) add(file, false);
	for (const key of credentialDirs) add(vars[key], true);
	add(env?.gnupgHome, true);
	return out;
}

/** p, as spelled or resolved, is a configured credential file or at or under a configured credential dir. */
function configuredSecret(p: string, env?: Env): boolean {
	const configured = configuredCredentials(env);
	if (configured.length === 0) return false;
	const self = [...new Set([p, physical(p)].filter((x): x is string => x !== null).map(foldName))];
	return configured.some(({ directory, places }) => places.some((t) => {
		const k = foldName(t);
		return self.some((q) => (directory ? within(q, k) : q === k));
	}));
}

export function isSecretPath(p: string, env?: Env, foldCase = false): boolean {
	if (configuredSecret(p, env) || credentialPath(p, env)) return true;
	// Folded, a name is secret when its lowercase or its APFS-safe key is: either may be what the file system opens.
	return foldCase ? secretName(p.toLowerCase()) || secretName(apfsKey(p)) : secretName(p);
}

function secretName(p: string): boolean {
	const base = path.posix.basename(p);
	if (SECRET_BASENAME.some((re) => re.test(base))) return true;
	if (p.endsWith(`/.ssh/${base}`) && SSH_PUBLIC.test(base)) return false;
	return SECRET_DIRS.some((d) => `${p}/`.includes(d));
}

/** A shell traverses a symlink before "..". The normalized argument and redirect paths lose that component. */
export function credentialThroughParent(c: SimpleCommand, env: Env): string | undefined {
	for (const word of [...c.args, ...c.redirects.map(r => r.word ?? "")]) {
		if (!hasDotDot(word)) continue;
		const operand = word.startsWith("-") && word.includes("=") ? word.slice(word.indexOf("=") + 1) : word;
		const expanded = expandHome(operand, env.home);
		if (!expanded || (!path.isAbsolute(expanded) && !c.cwd)) continue;
		const file = path.isAbsolute(expanded) ? expanded : `${c.cwd}/${expanded}`;
		if (configuredSecret(file, env)) return file;
	}
	return undefined;
}

/** Files that hold the guard's own policy or pi's credentials: never writable by the agent. */
export function isGuardPath(p: string, env: Env): boolean {
	const agent = `${env.home}/.pi/agent`;
	return (
		p.endsWith("/.pi/pi-guard.json") ||
		within(p, `${agent}/pi-guard`) ||
		p === `${agent}/pi-guard.json` ||
		p === `${agent}/settings.json` ||
		p === `${agent}/auth.json` ||
		p === `${agent}/trust.json` ||
		within(p, `${agent}/extensions`) ||
		within(p, `${agent}/npm`)
	);
}

const SYSTEM_DIRS = ["/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/var", "/opt", "/sys", "/proc", "/dev", "/System", "/Library", "/Applications", "/private"];

export function isSystemPath(p: string): boolean {
	return SYSTEM_DIRS.some((d) => within(p, d));
}

const NET_PROGRAMS = new Set(["curl", "wget", "nc", "ncat", "netcat", "ssh", "scp", "sftp", "ftp", "telnet", "socat", "http", "https", "aria2c", "rsync", "ping", "dig", "nslookup", "mosh"]);
const GIT_NET = new Set(["push", "fetch", "pull", "clone", "ls-remote", "submodule", "remote"]);
const PKG_MANAGERS = new Set(["npm", "pnpm", "yarn", "bun", "pip", "pip3", "uv", "cargo", "gem", "go", "composer", "poetry", "brew", "apt", "apt-get", "pacman", "dnf"]);
const PKG_NET_SUB = new Set(["install", "i", "add", "update", "upgrade", "up", "ci", "get", "fetch", "sync", "dlx", "x", "create", "init"]);
const PUBLISH_SUB = new Set(["publish", "push", "release", "upload"]);
const RUNNERS_NET = new Set(["npx", "pnpx", "bunx", "uvx", "pipx"]);
const TERRAFORM_NET_SUB = new Set(["init", "get", "plan", "apply", "destroy", "import", "refresh"]);
/** These reach the network too, but where they go depends on the host, which callers of netByTable judge themselves. */
const HOST_PROGRAMS = new Set(["ssh", "scp", "rsync"]);

/** The command reaches the network by the tables tagsOf reads. That is a network program, a git fetch, a package install or a runner. */
export function netByTable(c: SimpleCommand): boolean {
	const sub = positional(c)[0] ?? "";
	return (
		(NET_PROGRAMS.has(c.program) && !HOST_PROGRAMS.has(c.program)) ||
		(c.program === "git" && GIT_NET.has(sub)) ||
		(PKG_MANAGERS.has(c.program) && PKG_NET_SUB.has(sub)) ||
		RUNNERS_NET.has(c.program)
	);
}
const WRITERS = new Set(["rm", "rmdir", "mv", "cp", "touch", "mkdir", "ln", "tee", "chmod", "chown", "chgrp", "truncate", "install", "shred", "unlink", "dd", "rsync"]);
const READONLY = new Set([
	"ls", "cat", "head", "tail", "wc", "grep", "rg", "ag", "pwd", "echo", "printf", "which", "file", "stat", "du", "df",
	"tree", "sort", "uniq", "cut", "tr", "diff", "jq", "basename", "dirname", "realpath", "date", "true", "false",
	"test", "[", "less", "more", "type", "whoami", "uname", "nl", "column", "fd", "cd", "comm", "md5sum", "sha256sum",
]);
/**
 * Programs that print a version and exit when one of these flags is their only argument. Not cargo or go, since
 * rust-toolchain.toml and go.mod's toolchain line pick, or download, the binary that runs.
 */
const VERSION_FLAGS = new Map([["swift", ["--version"]], ["node", ["--version"]], ["bun", ["--version"]], ["python3", ["--version", "-V"]], ["git", ["--version"]]]);
const GIT_READONLY = new Set(["status", "diff", "log", "show", "rev-parse", "ls-files", "blame", "describe", "shortlog", "grep", "reflog"]);

/**
 * The positionals a read-only command can have, by program: any, a first word from a list (`only` = and
 * nothing after it), or none. readonlyProgram() checks it first, so overlaps() and the Z3 encoding may
 * rely on it to tell which deny rules a trusted host can clash with.
 */
export const READONLY_SHAPE = {
	anyArgs: new Set([...READONLY, "find", "command"]),
	firstWord: new Map([["git", [...GIT_READONLY]], ["tart", ["list", "ip"]]]),
	only: new Map([["git", ["branch", "remote"]]]),
	none: new Set(["hostname", ...VERSION_FLAGS.keys()]),
};

/** Could a read-only command run program (any when undefined) with positionals that start with argv? */
export function readonlyPossible(program: string | undefined, argv: string[]): boolean {
	if (program === undefined || READONLY_SHAPE.anyArgs.has(program)) return true;
	const first = READONLY_SHAPE.firstWord.get(program) ?? [];
	const only = READONLY_SHAPE.only.get(program) ?? [];
	if (argv.length === 0) return first.length > 0 || only.length > 0 || READONLY_SHAPE.none.has(program);
	return first.includes(argv[0]) || (argv.length === 1 && only.includes(argv[0]));
}
const INLINE_FLAGS: Record<string, string[]> = {
	python: ["-c"], python3: ["-c"], node: ["-e", "--eval", "-p", "--print"], perl: ["-e", "-E"], ruby: ["-e"], php: ["-r"], deno: ["eval"], bun: ["-e", "--eval"],
};

const GIT_GLOBAL_VALUE = new Set(["-C", "-c", "--namespace", "--config-env", "--git-dir", "--work-tree", "--exec-path"]);
const GIT_GLOBAL_FLAG = /^(--no-pager|-p|--paginate|-P|--bare|--no-replace-objects|--literal-pathspecs|--no-optional-locks|--(git-dir|work-tree|namespace|exec-path|config-env)=.*)$/;
const SUBCOMMAND_CLIS = new Set(["git", "npm", "pnpm", "yarn", "bun", "docker", "podman", "cargo", "pip", "pip3", "uv", "kubectl", "gh", "go", "deno", "helm", "terraform", "poetry", "composer"]);

/**
 * Args after program-level options. Git's global options are stripped (with
 * their values). For other subcommand CLIs a flag before the first positional
 * may take a value we cannot see, so the subcommand is `ambiguous`.
 */
function afterGlobal(c: SimpleCommand): { args: string[]; ambiguous: boolean } {
	const a = c.args;
	let i = 0;
	if (c.program === "git") {
		while (i < a.length) {
			if (GIT_GLOBAL_VALUE.has(a[i])) i += 2;
			else if (GIT_GLOBAL_FLAG.test(a[i])) i++;
			else break;
		}
	}
	const rest = a.slice(i);
	const ambiguous = SUBCOMMAND_CLIS.has(c.program) && rest.length > 0 && rest[0].startsWith("-") && rest.some((x) => !x.startsWith("-"));
	return { args: rest, ambiguous };
}

/** Git's subcommand and its args, after git's own options. */
export function gitArgs(c: SimpleCommand): string[] {
	return afterGlobal(c).args;
}

/** Git's options before the subcommand, such as `-c a=b` or `-C dir`. */
export function gitGlobals(c: SimpleCommand): string[] {
	return c.args.slice(0, c.args.length - afterGlobal(c).args.length);
}

export function positional(c: SimpleCommand): string[] {
	return afterGlobal(c).args.filter((a) => !a.startsWith("-"));
}

/** A flag precedes the subcommand of a subcommand CLI, so positional()[0] may not be the subcommand. */
export function ambiguousSubcommand(c: SimpleCommand): boolean {
	return afterGlobal(c).ambiguous;
}
export function flagsOf(c: SimpleCommand): string[] {
	return c.args.filter((a) => a.startsWith("-") && a !== "-").map((a) => a.split("=")[0]);
}

/**
 * Does flag f (as flagsOf gives it) turn on option opt, as getopt reads it? A long
 * option is also turned on by any unambiguous prefix (`--recur` is
 * `--recursive`), a short one by any cluster holding its letter (`-fr`, `-r9`,
 * `-4f`). Over-reads when a cluster holds an option value (`-ofoo`), which only
 * makes deny lists and hard-deny stricter.
 */
export function flagHits(f: string, opt: string): boolean {
	if (f === opt) return true;
	if (/^--[^-=]/.test(opt)) return f.startsWith("--") && f.length > 2 && opt.startsWith(f);
	if (/^-[a-zA-Z0-9]$/.test(opt)) return /^-[^-]/.test(f) && f.slice(1).includes(opt[1]);
	return false;
}

/**
 * Programs that read `scheme://…` and `user@host:…` as remote. To any other program such a word is a local path
 * (`tee https://x/y` writes ./https:/x/y), so it is resolved like one.
 */
const readsRemoteWords = (program: string) =>
	NET_PROGRAMS.has(program) || REMOTE_COPY.has(program) || PKG_MANAGERS.has(program) || RUNNERS_NET.has(program) || ["git", "gh", "docker", "podman"].includes(program);

const hasDotDot = (p: string) => p.split("/").includes("..");

/** Absolute POSIX path for a file: operand, or null for a foreign host or an unreadable path. */
function fileUrlPath(url: string, env: Env): string | null {
	// Git treats literal ? and # as path characters while curl strips their suffixes.
	const parts = /^file:(?:\/\/([^/?#]*))?([^?#]*)$/i.exec(url);
	if (!parts || (parts[1] && parts[1].toLowerCase() !== "localhost") || !parts[2].startsWith("/")) return null;
	try {
		const path = decodeURIComponent(parts[2]);
		return path.includes("\0") ? null : resolveIn(null, path, env.home);
	} catch {
		return null;
	}
}

/**
 * `scheme://host/path`, `user@host:path`, or `host:path` to a remote copier, whose path has no `..` segment. No remote
 * endpoint needs `..` to reach anything, so a word that has one is read as a local path.
 */
function remoteWord(program: string, v: string): boolean {
	if (/^[a-z]+:\/\//i.test(v)) return !hasDotDot(v.replace(/^[a-z]+:\/\/[^/]*/i, ""));
	if (/^[\w.-]+@[\w.-]+:/.test(v) || (REMOTE_COPY.has(program) && /^[\w.-]+:/.test(v))) return !hasDotDot(v.slice(v.indexOf(":") + 1));
	return false;
}

/** Every argument that might name a path, resolved; null entries are unresolvable. */
export function pathArgs(c: SimpleCommand, env: Env): (string | null)[] {
	const out: (string | null)[] = [];
	// Git reads a remote word only as an operand of a network subcommand, never as the value of -C, --git-dir or --work-tree.
	const firstRemote = !readsRemoteWords(c.program) ? Infinity : c.program !== "git" ? 0 : GIT_NET.has(positional(c)[0] ?? "") ? gitGlobals(c).length : Infinity;
	c.args.forEach((a, i) => {
		if (a === DYN || a.includes(DYN)) {
			out.push(null);
			return;
		}
		let v = a;
		if (a.startsWith("-")) {
			const eq = a.indexOf("=");
			if (eq < 0) return;
			v = a.slice(eq + 1);
		}
		if (i >= firstRemote && /^file:/i.test(v)) {
			out.push(fileUrlPath(v, env));
			return;
		}
		if (a.startsWith("-") && !/^[/~.]/.test(v) && !hasDotDot(v)) return;
		if (i >= firstRemote && remoteWord(c.program, v)) return;
		out.push(resolveIn(c.cwd, v, env.home));
	});
	return out;
}

/** Git subcommands that write files in the work tree. */
export const GIT_WORKTREE_WRITERS = new Set(["checkout", "restore", "reset", "clean", "stash", "rm", "mv", "apply", "worktree"]);

/** `git worktree add` options: those that take a value, and flags. */
const WORKTREE_ADD_VALUES = new Set(["-b", "-B", "--orphan", "--reason"]);
const WORKTREE_ADD_FLAGS = new Set(["--detach", "-d", "-f", "--force", "-q", "--quiet", "--checkout", "--no-checkout", "--lock", "--track", "--no-track", "--guess-remote", "--no-guess-remote", "--relative-paths", "--no-relative-paths"]);

/** The operands and options of `git worktree add`, or undefined for another call or an option this does not know. */
function worktreeAdd(c: SimpleCommand): { dir: string; rest: string[]; opts: string[] } | undefined {
	const a = afterGlobal(c).args;
	if (c.program !== "git" || a[0] !== "worktree" || a[1] !== "add") return undefined;
	const ops: string[] = [];
	const opts: string[] = [];
	for (let i = 2; i < a.length; i++) {
		const x = a[i];
		if (x === "--") {
			ops.push(...a.slice(i + 1));
			break;
		}
		if (WORKTREE_ADD_VALUES.has(x) && i + 1 < a.length) opts.push(a[i++]);
		else if (WORKTREE_ADD_FLAGS.has(x)) opts.push(x);
		else if (x.startsWith("-")) return undefined;
		else ops.push(x);
	}
	return ops.length === 0 ? undefined : { dir: ops[0], rest: ops.slice(1), opts };
}

/** The dirs a git worktree call creates, moves, repairs or removes, resolved from base; unresolved for an add it cannot read. */
export function gitWorktreeTargets(c: SimpleCommand, base: string | null, env: Env): (string | null)[] {
	const a = afterGlobal(c).args;
	if (a[0] !== "worktree" || a[1] === "list") return [];
	if (a[1] === "add") {
		const add = worktreeAdd(c);
		return [add === undefined || base === null ? null : resolveIn(base, add.dir, env.home)];
	}
	return a.slice(2).filter((x) => !x.startsWith("-")).map((x) => (base === null ? null : resolveIn(base, x, env.home)));
}

/** Paths the command's output redirects write. */
export function redirectTargets(c: SimpleCommand): (string | null)[] {
	const out: (string | null)[] = [];
	for (const r of c.redirects) {
		if (!isWriteRedirect(r)) continue;
		if (r.target?.startsWith("&")) continue;
		if (r.target === "/dev/null" || r.target === "/dev/stdout" || r.target === "/dev/stderr") continue;
		out.push(r.target);
	}
	return out;
}

/** Paths the command's input redirects read (`<`, `<>`, `<&` a file); null when unknown. A heredoc or here-string reads no file. */
export function readTargets(c: SimpleCommand): (string | null)[] {
	return c.redirects.filter((r) => (r.op === "<" || r.op === "<>" || r.op === "<&") && !r.target?.startsWith("&")).map((r) => r.target);
}

/** Input redirects on a built-in action must name files a local reader may open. */
export function readableInputs(c: SimpleCommand, env: Env): boolean {
	return readTargets(c).every((p) => p !== null && !isSecretPath(p, env) && (inProject(p, env) || openPath(p, env)));
}

/** Bash opens a socket for a redirect to /dev/tcp or /dev/udp. */
const netDevice = (p: string | null) => p !== null && (within(p, "/dev/tcp") || within(p, "/dev/udp"));

/** Paths the command writes: writer program arguments plus output redirects. */
export function writeTargets(c: SimpleCommand, env: Env): (string | null)[] {
	const out = redirectTargets(c);
	if (c.program === "scp") {
		// Only the last operand is written; skip it when it is remote.
		const dest = positional(c).at(-1);
		if (dest !== undefined && !isRemoteOperand(dest)) out.push(resolveIn(c.cwd, dest, env.home));
	}
	if (WRITERS.has(c.program)) {
		if (c.program === "dd") {
			for (const a of c.args) if (a.startsWith("of=")) out.push(resolveIn(c.cwd, a.slice(3), env.home));
		} else out.push(...pathArgs(c, env));
	}
	if (c.program === "sed" && c.args.some((a) => a === "-i" || a.startsWith("-i") || a === "--in-place")) {
		out.push(...pathArgs(c, env).slice(1));
	}
	if (c.program === "git" && GIT_WORKTREE_WRITERS.has(positional(c)[0] ?? "")) {
		out.push(c.cwd);
		out.push(...gitWorktreeTargets(c, gitGlobals(c).length ? null : c.cwd, env));
	}
	return out;
}

export function tagsOf(c: SimpleCommand, env: Env): Set<Tag> {
	const tags = new Set<Tag>();
	const pos = positional(c);
	const sub = pos[0] ?? "";
	const flags = flagsOf(c);

	if (c.via.includes("sudo") || c.via.includes("doas") || c.program === "su" || c.program === "sudo" || c.program === "doas") tags.add("privileged");
	if (NET_PROGRAMS.has(c.program)) {
		if (c.program !== "rsync" || c.args.some((a) => /^[\w.-]*@?[\w.-]+:/.test(a) || /^rsync:\/\//.test(a))) tags.add("net");
	}
	if (c.program === "git") {
		if (GIT_NET.has(sub) || sub === "send-email") tags.add("net");
		if (sub === "push") tags.add("push");
		if (sub === "reset" && flags.includes("--hard")) tags.add("destructive");
		if (sub === "clean" && flags.some((f) => /^-[a-zA-Z]*f/.test(f) || f === "--force")) tags.add("destructive");
		if ((sub === "checkout" || sub === "restore") && pos.includes(".")) tags.add("destructive");
		if (sub === "stash" && (pos[1] === "drop" || pos[1] === "clear")) tags.add("destructive");
		if (sub === "branch" && flags.includes("-D")) tags.add("destructive");
		if (sub === "worktree" && pos[1] === "remove" && flags.some((f) => f === "--force" || /^-[a-zA-Z]*f/.test(f))) tags.add("destructive");
	}
	if (c.program === "git" && c.args.some((a) => a === "-c" || a === "--config-env" || a === "--exec-path" || /^--(config-env|exec-path)=/.test(a))) tags.add("inline-code");
	// Unknown option before the subcommand: assume the worst reachable subcommand (push/publish).
	if (ambiguousSubcommand(c)) tags.add("net");
	if (c.program === "gh") tags.add("net");
	if (c.program === "docker" || c.program === "podman") {
		if (["push", "pull", "login", "run", "build"].includes(sub)) tags.add("net");
		if (sub === "push") tags.add("publish");
	}
	if (PKG_MANAGERS.has(c.program)) {
		if (PKG_NET_SUB.has(sub)) tags.add("net");
		if (PUBLISH_SUB.has(sub)) tags.add("publish").add("net");
		if (c.program === "npm" && sub === "run" && pos[1] === "publish") tags.add("publish");
	}
	if (RUNNERS_NET.has(c.program)) tags.add("net");
	if (c.program === "herdr" && herdrKind(c) === "screen") tags.add("net");
	// brew bundle installs what the project's Brewfile lists; terraform fetches providers and modules and calls cloud APIs.
	if (c.program === "brew" && sub === "bundle") tags.add("net");
	if (c.program === "terraform" && TERRAFORM_NET_SUB.has(sub)) tags.add("net");
	if (c.program === "twine" || c.program === "vsce") tags.add("publish").add("net");

	if (remoteExec(c)) tags.add("remote-exec");

	const inline = INLINE_FLAGS[c.program] ?? (/^python[0-9.]*$/.test(c.program) ? ["-c"] : undefined);
	if (inline && c.args.some((a) => inline.includes(a))) tags.add("inline-code");

	const paths = pathArgs(c, env);
	if (paths.some((p) => p !== null && isSecretPath(p, env)) || credentialThroughParent(c, env)) tags.add("secret-read");
	for (const r of c.redirects) if (r.target && !r.target.startsWith("&") && isSecretPath(r.target, env)) tags.add("secret-read");

	if (c.program === "rm" && flags.some((f) => /^-[a-zA-Z]*[rR]/.test(f) || f === "--recursive")) tags.add("destructive");
	if (c.program === "shred" || c.program === "truncate" || c.program === "dd") tags.add("destructive");

	const writes = writeTargets(c, env);
	const scratch = dataWrites(c, env).filter((p) => scratchFile(p, env));
	if (writes.some((p) => p === null || (!inProject(p, env) && !scratch.includes(p)))) tags.add("write-outside");

	const isReadonlyProgram = readonlyProgram(c);
	if (c.program === "git" && sub === "remote" && flags.includes("-v") && pos.length === 1) tags.delete("net");
	if (c.redirects.some((r) => netDevice(r.target))) tags.add("net");
	const reads = [...paths, ...readTargets(c)];
	const inside = c.cwd !== null && inProject(c.cwd, env) && reads.every((p) => p !== null && inProject(p, env));
	const readableOutside = c.cwd !== null && [c.cwd, ...reads].every((p) => p !== null && (inProject(p, env) || openPath(p, env))) && !recursiveContent(c);
	// A git dir in scratch may hold config the agent wrote there (core.fsmonitor runs a program on `git status`).
	const gitInScratch = c.program === "git" && gitDirs(c, env).some((p) => p === null || underScratch(p, env));
	const quiet = !c.dynamic && (inside || readableOutside) && !tags.has("secret-read") && c.via.length === 0 && envKeepsReadonly(c) && !gitInScratch;
	if (quiet && isReadonlyProgram && writes.length === 0) tags.add("readonly");
	else if (quiet && (isReadonlyProgram || plainTee(c)) && writes.length > 0 && writes.every((p) => p !== null && scratch.includes(p))) tags.add("scratch-write");
	if (runsWritten(c, env)) tags.add("runs-written");
	return tags;
}

/**
 * The session, or another command of the call, may have written under scratch, so a file there may be the agent's and
 * unseen. Which files it wrote cannot be known exactly (globs, CDPATH, writers the effect table does not list), so from
 * then on this fails closed.
 */
function tainted(c: SimpleCommand, env: Env): boolean {
	return !!env.scratchTainted || (env.callWriters ?? []).some((copies) => c.mayRepeat || !copies.includes(c));
}

/**
 * How c may run what the agent wrote to scratch, as a phrase that follows the program name; undefined when it may not.
 * Once scratch is tainted, a command that is not a pure reader or cd asks when it is exposed (see exposure) or another
 * command of its call names a scratch spelling (Env.callNames: `cat f | bash`, `CDPATH=dir cd d && bash x`).
 */
export function runsWritten(c: SimpleCommand, env: Env): string | undefined {
	if (!tainted(c, env) || onlySetsDir(c) || pureReader(c, env)) return undefined;
	const named = env.callNames?.replaceAll(DYN, "$…");
	return exposure(c, env) ?? (named === undefined ? undefined : `in a call with ${named}, which may name a scratch path, while scratch may hold a file the agent wrote`);
}

/**
 * Why c may reach a scratch path, or undefined: a word, assignment or export of it spells a scratch dir or cannot be
 * resolved, an assignment changes where programs look for files, or it runs in, at or above a scratch dir or in an
 * unknown one. Text only, no file-system calls.
 */
function exposure(c: SimpleCommand, env: Env): string | undefined {
	const w = exposedWord(c, env);
	if (w !== undefined) return `handed ${w.replaceAll(DYN, "$…")}, which may name a scratch path, while scratch may hold a file the agent wrote`;
	if (c.cwd === null) return "run in an unknown directory while scratch may hold a file the agent wrote";
	const dir = folded(c.cwd);
	if (!inProject(c.cwd, env) && scratchSpellings(env).some((s) => dir.includes(s) || within(s, dir))) return `run in ${c.cwd}, in or above a scratch dir, while scratch may hold a file the agent wrote`;
	return undefined;
}

/** Names that change where a program finds code or files (CDPATH, PYTHONPATH, PERL5LIB, NODE_OPTIONS, LD_PRELOAD). */
const RISKY_ENV = /^(HOME|BASH_ENV|ENV|\w*PATH|\w*LIB|\w*OPT|\w*_OPTIONS|LD_\w*|DYLD_\w*)=/;

function exposedWord(c: SimpleCommand, env: Env): string | undefined {
	return ownWords(c, env).find((w) => scratchWord(w, env, c.cwd)) ?? [...c.assigns, ...c.envSet].find((a) => RISKY_ENV.test(a) || scratchWord(a, env, c.cwd));
}

/** Programs that only print, test or exit, so an unresolved word to them stands for text. */
const OUTPUT_ONLY = new Set(["echo", "printf", "test", "[", "exit"]);

/** Unresolved only in words the program prints or compares, with every redirect resolved (a heredoc has no target). */
export function textOnlyDynamic(c: SimpleCommand): boolean {
	return (
		c.textOnly === true &&
		OUTPUT_ONLY.has(c.program) &&
		c.argv0 === c.program &&
		!(c.program === "printf" && c.args[0]?.startsWith("-v")) &&
		c.redirects.every((r) => r.target !== null || r.op.startsWith("<<"))
	);
}

/** c may write under scratch: a write target there or unknown, or, for a program that is not read-only, any exposure. */
export function mayWriteScratch(c: SimpleCommand, env: Env): boolean {
	if (writeTargets(c, env).some((p) => p === null || scratchWord(p, env))) return true;
	if (c.dynamic && textOnlyDynamic(c)) return false;
	return !onlySetsDir(c) && !readonlyProgram(c) && !pureReader(c, env) && exposure(c, env) !== undefined;
}

/** The scratch dirs as words may spell them, lowercased: /tmp, /var/folders and the scratch roots, with and without /private. */
function scratchSpellings(env: Env): string[] {
	const all = [...SCRATCH_SPELLINGS, "/var/folders", "/private/var/folders", ...scratchRoots(env)];
	return [...new Set(all.flatMap((s) => [s, s.replace(/^\/private\//, "/")]).map((s) => s.toLowerCase()))];
}

/**
 * w may name a scratch path: it is unresolved, it spells a scratch dir anywhere after `//`, `/./` and `x/..` fold
 * (globs, braces, `..` and glued flags included), a relative piece with `..` reaches one from cwd, or a piece holds a
 * glob, brace or escape that may expand to one (`/t?p`, `{..,a}/x`).
 */
export function scratchWord(w: string, env: Env, cwd: string | null = null): boolean {
	if (w.includes(DYN)) return true;
	const t = unproject(folded(w), env);
	const spellings = scratchSpellings(env);
	if (t.includes("$tmpdir") || t.includes("${tmpdir}") || spellings.some((s) => t.includes(s))) return true;
	return t.split(/[\s=:,;|&()<>'"]+/).some((p) => {
		const rel = p.replace(/^-+[a-z]*/, "");
		const joined = cwd !== null && rel.includes("..") && !rel.startsWith("/") ? unproject(folded(`${cwd}/${rel}`), env) : "";
		if (spellings.some((s) => joined.includes(s))) return true;
		const at = p.search(/[*?[{\\]/);
		if (at < 0) return false;
		const from = p.startsWith("-") ? p.indexOf("/") : p.startsWith("/") ? 0 : -1;
		const lit = from >= 0 && from < at ? p.slice(from, at) : "";
		return (lit !== "" && spellings.some((s) => s.startsWith(lit))) || p.includes("..") || /\{[^{}]*(,|\.\.)[^{}]*\}|\\[0-7xu]/.test(p);
	});
}

/** Programs that read the files they are named and run nothing, whatever the file holds. */
const PURE_READERS = new Set(["cat", "head", "tail", "wc", "ls", "stat", "file", "diff", "cmp", "grep", "rg", "md5", "md5sum", "shasum", "xxd", "od"]);

/**
 * c only reads the paths it names and prints them: a pure reader by its bare name, with no wrapper, no assignment or
 * export that changes where programs look (PATH, RIPGREP_CONFIG_PATH, PERL5LIB for shasum) or names scratch, and no output file outside scratch
 * (`cat f > Makefile`, `xxd -r f Makefile` copy it).
 */
function pureReader(c: SimpleCommand, env: Env): boolean {
	const known = PURE_READERS.has(c.program) || /^sha\d+sum$/.test(c.program);
	const runs = c.program === "rg" && writeOrExecFlag(c);
	const copies = (c.program === "xxd" && positional(c).length > 1) || redirectTargets(c).some((p) => p === null || scratchPlace(p, env) === undefined);
	const hook = (a: string) => RISKY_ENV.test(a) || ENV_HOOK.test(a.slice(0, a.indexOf("="))) || (!a.includes(DYN) && scratchWord(a, env));
	const quiet = c.via.length === 0 && ![...c.assigns, ...c.envSet].some(hook);
	return known && !runs && !copies && quiet && standardProgram(c);
}

/** A project or own worktree in a scratch dir is not scratch: t with each root, as a path prefix, spelled `/project`. */
function unproject(t: string, env: Env): string {
	for (const r of [env.root, ...(env.roots ?? [])]) {
		const root = r.toLowerCase();
		let re = projectSpelling.get(root);
		if (!re) projectSpelling.set(root, (re = new RegExp(`${root.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![^/:,=\\s'"])`, "g")));
		t = t.replace(re, "/project");
	}
	return t;
}
const projectSpelling = new Map<string, RegExp>();

/** s lowercased with `//`, `/./` and `x/..` folded lexically, wherever they appear in it. */
function folded(s: string): string {
	let t = s.toLowerCase().replace(/\/+/g, "/").replace(/\/\.(?=\/|$)/g, "");
	for (let prev = ""; prev !== t; ) {
		prev = t;
		t = t.replace(/\/(?!\.\.(?:\/|$))[^/]+\/\.\.(?=\/|$)/, "").replace(/^\/\.\.(?=\/|$)/, "");
	}
	return t;
}

/** The words of c that may name a local file it loads: all of them except the paths it only writes or removes and what runs or lands on another host. */
function ownWords(c: SimpleCommand, env: Env): string[] {
	const mine = new Set<string>([...dataWrites(c, env), ...(DELETERS.has(c.program) ? pathArgs(c, env).filter((p): p is string => p !== null) : [])]);
	const out = [c.argv0, ...(c.wrapperArgs ?? [])];
	// The dir a new worktree goes to: git makes it and checks the project out there, running nothing from it.
	const add = worktreeAdd(c)?.dir;
	const local = REMOTE_COPY.has(c.program) ? c.args.filter((a) => !isRemoteOperand(a)) : c.program === "ssh" ? c.args.slice(0, c.args.length - sshArgs(c).rest.length) : c.args.filter((a) => a !== add);
	out.push(...(c.program === "tee" || DELETERS.has(c.program) ? local.filter((a) => a.startsWith("-") || !mine.has(resolveIn(c.cwd, a, env.home) ?? "")) : local));
	for (const r of c.redirects) {
		if (isWriteRedirect(r)) continue;
		if (r.op.startsWith("<<") && r.op !== "<<<") out.push(r.body ?? DYN);
		else out.push(r.word ?? r.target ?? DYN);
	}
	return out;
}

/**
 * The first word or assignment of the call that exposes a command (see exposedWord). What a pure reader names reaches
 * another command only through a pipe, so it counts only when its pipeline goes on to a command that is not one.
 */
export function callNames(groups: SimpleCommand[][], env: Env): string | undefined {
	const pipedOn = (i: number) => {
		for (let j = i + 1; groups[j]?.[0].piped; j++) if (groups[j].some((c) => !pureReader(c, env))) return true;
		return false;
	};
	for (const [i, group] of groups.entries()) {
		for (const c of group) {
			const w = pureReader(c, env) && !pipedOn(i) ? undefined : exposedWord(c, env);
			if (w !== undefined) return w;
		}
	}
	return undefined;
}

/** Programs that only remove the paths they are given. */
const DELETERS = new Set(["rm", "rmdir", "unlink"]);

/** The dirs git finds its repo and config from: the cwd and the values of -C, --git-dir and --work-tree. */
export function gitDirs(c: SimpleCommand, env: Env): (string | null)[] {
	const out = [c.cwd];
	const g = gitGlobals(c);
	g.forEach((a, i) => {
		const eq = /^--(git-dir|work-tree)=(.*)$/.exec(a);
		if (eq) out.push(resolveIn(c.cwd, eq[2], env.home));
		else if (["-C", "--git-dir", "--work-tree"].includes(a) && g[i + 1] !== undefined) out.push(resolveIn(c.cwd, g[i + 1], env.home));
	});
	return out;
}

/** A path written as absolute with no `..`: the parser resolves `..` by spelling, the kernel through links. */
const spelledAbsolute = (w: string) => w.startsWith("/") && !w.split("/").includes("..");

/**
 * Data writes a scratch dir may take with no card: output redirects and tee's files, spelled absolute. Other writers
 * can plant a link or mark a file to run (ln, cp, chmod, install), so their writes stay outside the project.
 */
export function dataWrites(c: SimpleCommand, env: Env): string[] {
	const out: (string | null)[] = c.redirects.filter((r) => isWriteRedirect(r) && r.word !== undefined && spelledAbsolute(r.word)).map((r) => r.target);
	if (c.program === "tee") out.push(...c.args.filter((a) => !a.startsWith("-") && spelledAbsolute(a)).map((a) => resolveIn(c.cwd, a, env.home)));
	return out.filter((p): p is string => p !== null);
}

/** tee with only options that change how it writes, not where. */
function plainTee(c: SimpleCommand): boolean {
	return c.program === "tee" && standardProgram(c) && c.args.every((a) => !a.startsWith("-") || ["-a", "--append", "-i", "--ignore-interrupts"].includes(a));
}

/**
 * Outside the project, a path a read-only command may touch without asking:
 * no dot-file or dot-dir component (tokens, history, app config), not under
 * ~/Library (mail, browser history, app data) or /proc (process environments).
 */
function openPath(p: string, env: Env): boolean {
	if (within(p, `${env.home}/Library`) || within(p, "/proc") || netDevice(p)) return false;
	return !p.split("/").some((part) => part.startsWith(".") && part !== "." && part !== "..");
}

/** Reads file contents recursively, into dot-dirs the path check never sees. */
export function recursiveContent(c: SimpleCommand): boolean {
	const cluster = (letters: string) => c.args.some((a) => /^-[a-zA-Z.]+$/.test(a) && [...letters].some((ch) => a.slice(1).includes(ch)));
	if (["grep", "egrep", "fgrep", "diff"].includes(c.program)) return cluster("rR") || c.args.some((a) => a === "--recursive" || a === "--directories=recurse" || a === "--dereference-recursive");
	if (c.program === "rg") return cluster("u.") || c.args.some((a) => a === "--hidden" || a === "--unrestricted");
	if (c.program === "ag") return cluster("u") || c.args.some((a) => a === "--hidden" || a === "--unrestricted");
	return false;
}

/** Flags that make a read-only program write a file or run a command: short letters (also inside clusters) and long names. */
const WRITE_OR_EXEC_FLAGS: Record<string, { short?: string; long?: string[] }> = {
	sort: { short: "o", long: ["--output", "--compress-program"] },
	tree: { short: "o" },
	rg: { long: ["--pre", "--hostname-bin"] },
	ag: { long: ["--pager"] },
	fd: { short: "xX", long: ["--exec", "--exec-batch"] },
	date: { short: "s", long: ["--set"] },
	file: { short: "C", long: ["--compile"] },
	less: { short: "oO", long: ["--log-file", "--LOG-FILE"] },
	git: { short: "O", long: ["--output", "--ext-diff", "--open-files-in-pager"] },
};

function writeOrExecFlag(c: SimpleCommand): boolean {
	const t = WRITE_OR_EXEC_FLAGS[c.program];
	if (!t) return false;
	return c.args.some((a) => {
		if (a.startsWith("--")) return t.long?.includes(a.split("=")[0]) ?? false;
		return /^-[a-zA-Z]/.test(a) && [...(t.short ?? "")].some((ch) => a.slice(1).replace(/[^a-zA-Z].*$/, "").includes(ch));
	});
}

/** `tart list` with only its own options, which are --source, --format (as two words or with =) and -q/--quiet. */
function tartList(args: string[]): boolean {
	if (args[0] !== "list") return false;
	for (let i = 1; i < args.length; i++) {
		const a = args[i];
		if (a === "-q" || a === "--quiet" || /^--(source|format)=/.test(a)) continue;
		if ((a === "--source" || a === "--format") && i + 1 < args.length) i++;
		else return false;
	}
	return true;
}

/** `tart ip NAME` with no option: a lookup of the VM's address. */
/**
 * herdr's CLI talks to the herdr server over its unix socket (feedback F1, 2026-12-16). The sandbox must not reach it:
 * the server types into other panes, so a boxed call with the socket could run anything outside the box. Lists and
 * status only read. A pane's screen may show secrets: a card, which a session rule may cover. Everything else acts in
 * another pane or on the server, and so does any call naming another machine or session (--machine, --remote, --session).
 * Lists and status stay questions (V17): the box sends them to a card (boxable.ts hostOnly), which a saved rule answers.
 */
const HERDR_READ = new Map([["pane", ["list", "current", "get", "layout", "process-info", "neighbor", "edges"]], ["agent", ["list", "get"]], ["status", ["", "server", "client"]]]);
const HERDR_SCREEN = new Map([["pane", ["read", "wait-output"]], ["agent", ["read", "wait"]]]);
export function herdrKind(c: SimpleCommand): "read" | "screen" | "act" {
	if (c.args.some((a) => /^--(machine|remote|session)(=|$)/.test(a)) || c.args[0]?.startsWith("-")) return "act";
	const [group = "", verb = ""] = c.args;
	if (HERDR_READ.get(group)?.includes(verb)) return "read";
	if (HERDR_SCREEN.get(group)?.includes(verb)) return "screen";
	return "act";
}

export function tartIp(args: string[]): boolean {
	return args.length === 2 && args[0] === "ip" && TART_VM.test(args[1]);
}

/** Directories a bare program name resolves through, so naming one of their files adds nothing unknown. */
export const PROGRAM_DIRS = ["/bin", "/usr/bin", "/sbin", "/usr/sbin", "/usr/local/bin", "/opt/homebrew/bin", "/home/linuxbrew/.linuxbrew/bin"];

/**
 * argv[0] is a bare name the shell looks up in PATH, or a file in one of PROGRAM_DIRS. Any other path
 * (./git, /tmp/evil/cat, ~/bin/node) is a binary we know nothing about, whatever its name.
 */
export function standardProgram(c: SimpleCommand): boolean {
	return !c.argv0.includes("/") || PROGRAM_DIRS.some((d) => c.argv0 === `${d}/${c.program}`);
}

/**
 * Environment policy for read-only commands, in one place. A hook makes a program run or load other code (pagers,
 * diff and editor commands, preloads, startup files, config roots, option variables), so it ends read-only wherever
 * it is set. A prefix on the command (`LC_ALL=C sort`) must also be a display setting. A value an earlier statement
 * set (`X=1; ls`, `export FOO=1; ls`) only must not be a hook. A dynamic value is never known to be safe.
 */
const ENV_HOOK =
	/^(PATH|IFS|PROMPT_COMMAND|PS4|SHELLOPTS|BASHOPTS|CDPATH|BASH_ENV|ENV|HOME|ZDOTDIR|INPUTRC|XDG_CONFIG_HOME|XDG_CONFIG_DIRS|GIT_\w*|PAGER|MANPAGER|LESS|LESSOPEN|LESSCLOSE|LESSKEY|LESSKEYIN|EDITOR|VISUAL|SSH_ASKPASS|\w*_OPTIONS|PYTHONSTARTUP|PERL5OPT|RUBYOPT|RIPGREP_CONFIG_PATH|LD_\w*|DYLD_\w*)$/;
const ENV_DISPLAY = /^(LC_\w+|LANG|TZ|NO_COLOR|TERM|COLUMNS|CLICOLOR|FORCE_COLOR)$/;
const QUIET_PAGER = /^(PAGER|GIT_PAGER|MANPAGER)=(cat|less)$/;

function envSafe(assign: string, prefix: boolean): boolean {
	if (assign.includes(DYN)) return false;
	if (QUIET_PAGER.test(assign)) return true;
	const name = assign.slice(0, assign.indexOf("="));
	return !ENV_HOOK.test(name) && (!prefix || ENV_DISPLAY.test(name));
}

/** A display setting (locale, colour, width, a quiet pager), the only kind a call that sends credentials may carry. */
export function envDisplayOnly(assign: string): boolean {
	return !assign.includes(DYN) && (QUIET_PAGER.test(assign) || ENV_DISPLAY.test(assign.slice(0, assign.indexOf("="))));
}

/** The command's environment cannot change what it runs or reads. */
export function envKeepsReadonly(c: SimpleCommand): boolean {
	return c.assigns.every((a) => envSafe(a, true)) && c.envSet.every((a) => envSafe(a, false));
}

/** Git options before the subcommand that set config or the helper path. Config can run any program (core.fsmonitor, diff.external). */
function gitConfigOption(c: SimpleCommand): boolean {
	if (c.program !== "git") return false;
	const globals = c.args.slice(0, c.args.length - afterGlobal(c).args.length);
	return globals.some((a) => a === "-c" || a === "--config-env" || /^--(config-env|exec-path)=/.test(a));
}

/** The program and its arguments only read (paths and redirects aside). */
export function readonlyProgram(c: SimpleCommand): boolean {
	if (!standardProgram(c) || gitConfigOption(c)) return false;
	const pos = positional(c);
	const sub = pos[0] ?? "";
	const flags = flagsOf(c);
	if (!readonlyPossible(c.program, pos) || writeOrExecFlag(c)) return false;
	if (c.program === "uniq" && pos.length > 1) return false;
	// `test -v 'a[$(id)]'` expands the subscript in the name, which runs code.
	if ((c.program === "test" || c.program === "[") && c.args.some((a, i) => (a === "-v" || a === "-R") && !/^[A-Za-z_][A-Za-z0-9_]*$/.test(c.args[i + 1] ?? "x"))) return false;
	return (
		(READONLY.has(c.program) && !(c.program === "find")) ||
		(c.program === "git" && GIT_READONLY.has(sub)) ||
		(c.program === "hostname" && (c.args.length === 0 || (c.args.length === 1 && c.args[0] === "-s"))) ||
		(c.args.length === 1 && (VERSION_FLAGS.get(c.program)?.includes(c.args[0]) ?? false)) ||
		(c.program === "tart" && (tartList(c.args) || tartIp(c.args))) ||
		(c.program === "command" && commandLookup(c.args)) ||
		(c.program === "git" && sub === "branch" && flags.every((f) => ["-a", "-r", "-v", "-vv", "--list", "--show-current"].includes(f)) && pos.length === 1) ||
		(c.program === "git" && sub === "remote" && flags.includes("-v") && pos.length === 1) ||
		(c.program === "find" && !c.args.some((a) => ["-exec", "-execdir", "-delete", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"].includes(a)))
	);
}

/**
 * `cd`/`pushd`/`popd`, or `set` with only options (`set -euo pipefail`), with no
 * redirects or wrappers: only sets shell state (cwd, options) for later commands.
 */
export function onlySetsDir(c: SimpleCommand): boolean {
	const shellState =
		c.program === "cd" || c.program === "pushd" || c.program === "popd" || (c.program === "set" && c.args.length > 0 && c.args.every((a) => /^[-+][a-zA-Z]*$/.test(a) || /^[a-z]+$/.test(a)));
	return shellState && standardProgram(c) && c.redirects.length === 0 && c.via.length === 0 && !c.dynamic;
}

// ---------------------------------------------------------------------------
// Remote execution and remote copy: approved one call at a time
// ---------------------------------------------------------------------------

export const REMOTE_COPY = new Set(["scp", "sftp", "rsync"]);

const gitChanges = new Set(["commit-tree", "fast-import", "update-ref", "merge", "pull", "rebase", "cherry-pick", "revert", "am", "send-email"]);
let gitBuiltins: Set<string> | undefined;

function forgePublication(args: string[]): boolean {
	const [group, verb] = args.filter((arg, i) => !arg.startsWith("-") && !["-R", "--repo"].includes(args[i - 1]));
	if (group === "pr") return verb === "create";
	if (group === "repo") return verb === "sync";
	if (group === "release") return verb === "create" || verb === "upload";
	if (group !== "api") return false;

	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a === "graphql" || /^--header(?:=|$)/.test(a)) return true;
		if (/^--(?:field|raw-field|input)(?:=|$)/.test(a)) return true;
		if (a === "--method" && args[i + 1] !== "GET") return true;
		if (a.startsWith("--method=") && a !== "--method=GET") return true;
		if (/^-[^-]/.test(a)) {
			// Boolean short options can precede a value option in the same word.
			const option = a.slice(1).replace(/^i+/, "");
			if (["H", "f", "F"].includes(option[0])) return true;
			if (option[0] === "X" && (option.slice(1) || args[i + 1]) !== "GET") return true;
		}
	}
	return false;
}

export function gitReviewKind(c: SimpleCommand): "commit" | "push" | "other" | undefined {
	if (c.program === "gh") return forgePublication(c.args) ? "other" : undefined;
	if (c.program !== "git") return undefined;
	const [sub, verb] = afterGlobal(c).args;
	if (sub === "commit" || sub === "push") return sub;
	if (!sub || (sub === "--version" && c.args.length === 1)) return undefined;
	if (ambiguousSubcommand(c) || gitChanges.has(sub) ||
		(sub === "stash" && !["list", "show"].includes(verb))) return "other";
	// An unrecognised subcommand can expand to any configured alias.
	return gitBuiltin(sub) ? undefined : "other";
}

/** A subcommand built into git; any other name can expand to a configured alias. */
export function gitBuiltin(sub: string): boolean {
	gitBuiltins ??= new Set((spawnSync("git", ["-c", "core.fsmonitor=false", "--list-cmds=builtins"], { encoding: "utf8" }).stdout ?? "").trim().split("\n"));
	return gitBuiltins.has(sub);
}

const configReadModifiers = new Set([
	"--local", "--global", "--system", "--worktree", "--includes", "--no-includes", "--null", "-z", "--name-only",
	"--fixed-value", "--bool", "--int", "--bool-or-int", "--bool-or-str", "--path", "--expiry-date",
]);

function configReads(args: string[]): boolean {
	let read = false;
	let show = false;
	for (let i = 0; i < args.length; i++) {
		const arg = args[i];
		if (arg === "--" || !arg.startsWith("-")) {
			// Config stops parsing options at the key. A second operand sets its value.
			const operands = arg === "--" ? args.slice(i + 1) : args.slice(i);
			return read || (show && operands.length === 1 && operands[0].includes("."));
		}
		if (["--get", "--list", "--get-regexp"].includes(arg)) read = true;
		else if (["--show-origin", "--show-scope", "--show-names"].includes(arg)) show = true;
		else if (["-f", "--file", "--blob", "--type", "--default"].includes(arg)) i++;
		else if (!configReadModifiers.has(arg) && !/^(?:--(?:file|blob|type|default)=|-f.)/.test(arg)) return false;
	}
	return read || show;
}

const applyModifiers = new Set([
	"index", "cached", "reverse", "ignore-whitespace", "ignore-space-change", "unidiff-zero", "recount", "summary",
	"verbose", "quiet", "allow-empty", "binary", "allow-binary-replacement", "add", "intent-to-add", "unsafe-paths",
	"3way", "ours", "theirs", "union", "reject", "allow-overlap", "inaccurate-eof",
]);

function applyOnlyChecks(args: string[]): boolean {
	const modes = new Set<string>();
	for (let i = 0; i < args.length; i++) {
		const arg = args[i];
		if (arg === "--") break;
		if (!arg.startsWith("-") || arg === "-") continue;
		if (["-C", "-p", "--include", "--exclude", "--directory", "--whitespace"].includes(arg)) {
			i++;
			continue;
		}
		if (/^(?:-[Cp]\d+$|-[3NqRvz]+$|--(?:include|exclude|directory|whitespace)=)/.test(arg)) continue;
		const flag = arg.replace(/^--(?:no-)?/, "");
		if (["check", "stat", "numstat"].includes(flag)) {
			if (arg.startsWith("--no-")) modes.delete(flag);
			else modes.add(flag);
		} else if (!applyModifiers.has(flag)) return false;
	}
	return modes.size > 0;
}

/** A config edit or applied patch can write files not named by the command. */
function unverifiedGitWrite(c: SimpleCommand): boolean {
	if (c.program !== "git") return false;
	const [sub, ...args] = afterGlobal(c).args;
	return sub === "am" || (sub === "config" && !configReads(args)) || (sub === "apply" && !applyOnlyChecks(args));
}

/**
 * Why no saved rule may cover the command, or undefined when one may. Remote commands are arbitrary code
 * elsewhere; remote copies read or write paths on another machine that no local path glob can confine.
 */
export function onceOnly(c: SimpleCommand, tags: Set<Tag>): string | undefined {
	if (tags.has("runs-written")) return "runs a file the agent wrote to a scratch dir";
	if (unverifiedGitWrite(c)) return "the git write destination is unverified";
	if (gitReviewKind(c)) return "each git diff needs review";
	if (tags.has("remote-exec")) return c.program === "herdr" ? "acts in another herdr pane or on the herdr server" : "runs a command on another machine";
	if (REMOTE_COPY.has(c.program) && tags.has("net")) return "copies files to or from another machine";
	return undefined;
}

/** Tags that keep a call outside the classifier envelope: Jev may never auto-allow them. */
const SENSITIVE: Tag[] = ["net", "push", "publish", "privileged", "write-outside", "secret-read", "inline-code", "remote-exec", "runs-written"];

export function sensitiveTags(tags: Set<Tag>): Tag[] {
	return [...tags].filter((t) => SENSITIVE.includes(t));
}
const SSH_VALUE_FLAGS = new Set("BbcDEeFIiJLlmOoPpQRSWw");
const SFTP_VALUE_FLAGS = new Set("BbcDFiJloPRSsX");
/** ssh -o options that run a command (locally or remotely). */
const SSH_CODE_OPTION = /^\s*(ProxyCommand|LocalCommand|RemoteCommand|KnownHostsCommand|Match|PermitLocalCommand)\b/i;

function isRemoteOperand(a: string): boolean {
	return /^([\w.-]+@)?[\w.-]+:/.test(a) || /^rsync:\/\//.test(a);
}

/** Feeds data to stdin: heredoc, here-string, input redirect or pipe. */
function stdinFed(c: SimpleCommand): boolean {
	return !!c.piped || c.redirects.some((r) => r.op === "<" || r.op === "<<" || r.op === "<<-" || r.op === "<<<" || r.op === "<>");
}

/** ssh-style options: value flags (attached or not), the destination, and what follows it. */
export function sshArgs({ program, args }: SimpleCommand): { host?: string; rest: string[]; flags: Set<string>; options: string[] } {
	const valueFlags = program === "sftp" ? SFTP_VALUE_FLAGS : SSH_VALUE_FLAGS;
	const flags = new Set<string>();
	const options: string[] = [];
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a === "--") return { host: args[i + 1], rest: args.slice(i + 2), flags, options };
		if (!a.startsWith("-") || a === "-") return { host: a, rest: args.slice(i + 1), flags, options };
		for (let j = 1; j < a.length; j++) {
			const ch = a[j];
			flags.add(ch);
			if (!valueFlags.has(ch)) continue;
			const value = a.slice(j + 1) || args[++i] || "";
			if (ch === "o") options.push(value);
			break;
		}
	}
	return { rest: [], flags, options };
}

const SSH_LIKE = new Set(["ssh", "sftp", "mosh"]);
const COPY_LIKE = new Set(["scp", "rsync"]);

/** The one host an ssh/sftp/mosh/scp/rsync command talks to, as written; undefined for anything else. */
export function egressHost(c: SimpleCommand): string | undefined {
	if (c.dynamic) return undefined;
	if (SSH_LIKE.has(c.program)) return sshArgs(c).host;
	if (!COPY_LIKE.has(c.program)) return undefined;
	const hosts = new Set(c.args.filter((a) => !a.startsWith("-") && /^[^/]*:/.test(a)).map((a) => a.slice(0, a.indexOf(":"))));
	return hosts.size === 1 ? [...hosts][0] : undefined;
}

/** Runs code on another machine or in a container (or runs a local helper command via ssh options). */
export function remoteExec(c: SimpleCommand): boolean {
	const p = c.program;
	const pos = positional(c);
	const flags = flagsOf(c);
	if (p === "ssh") {
		const s = sshArgs(c);
		if (s.rest.length > 0 || s.flags.has("F") || s.options.some((o) => SSH_CODE_OPTION.test(o))) return true;
		return stdinFed(c) && !s.flags.has("N") && !s.flags.has("W");
	}
	if (p === "scp" || p === "sftp") {
		const s = sshArgs(c);
		return s.flags.has("S") || s.flags.has("F") || s.options.some((o) => SSH_CODE_OPTION.test(o));
	}
	if (p === "rsync") return flags.some((f) => f === "-e" || f === "--rsh" || f === "--rsync-path") || c.args.some((a) => /^-[a-zA-Z]*e/.test(a) && !a.startsWith("--"));
	if (p === "mosh") {
		if (flags.some((f) => f === "--ssh" || f === "--server" || f === "--client")) return true;
		const rest = c.args.filter((a, i) => !a.startsWith("-") && c.args[i - 1] !== "-p" && c.args[i - 1] !== "--port");
		return rest.length > 1;
	}
	if (p === "herdr") return herdrKind(c) === "act";
	if (p === "docker" || p === "podman") return pos.some((a) => a === "exec" || a === "run");
	if (p === "kubectl" || p === "oc") return pos.some((a) => a === "exec" || a === "run" || a === "debug" || a === "attach");
	if (p === "gcloud") return pos.includes("ssh") && (flags.includes("--command") || c.args.includes("--"));
	if (p === "aws") return (pos.includes("ssm") && pos.includes("send-command")) || (pos.includes("ecs") && pos.includes("execute-command"));
	if (p === "vagrant") return pos[0] === "ssh" && (flags.includes("-c") || flags.includes("--command") || c.args.includes("--"));
	return false;
}
