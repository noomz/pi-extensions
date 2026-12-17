import fs from "node:fs";
import path from "node:path";
import { gitControlPaths, gitPaths } from "../code-bearing.ts";
import { CREDENTIAL_PATHS, credentialDirs, credentialFiles, credentialPath, type Env, foldName, isSecretPath, liveRoots, physical, scratchRoots, SECRET_BASENAME, SECRET_DIRS, within } from "../effects.ts";
import { expandHome } from "../parse.ts";
import type { Scratch } from "./scratch.ts";
import type { BoxPolicy } from "./types.ts";

/** Relative to home. */
export const BUILD_CACHE_DIRS = [".cache", "Library/Caches", "Library/Developer/Xcode/DerivedData", "Library/Caches/ccache", ".ccache", "Library/Caches/Mozilla.sccache"];
/** Relative to home: tools the agent runs, so a boxed command must not replace them. */
export const EXEC_DIRS = [".cargo/bin", ".bun/bin", ".local/bin", "go/bin", ".rustup/toolchains", ".npm/_npx", ".cache/pre-commit", ".cache/node/corepack"];
/** Relative to home. */
export const HIDDEN_DIRS = [
	".ssh", ".pi", ".aws", ".gnupg", ".config/gh", ".config/gcloud", ".docker", ".kube", "Library/Keychains",
	"Library/Application Support/Google/Chrome", "Library/Application Support/Firefox", "Library/Safari", ".mozilla",
	".config/google-chrome", ".config/chromium", ".config/github-copilot", ".azure",
];
/** Relative to home: shell and REPL history. Credential files are in CREDENTIAL_PATHS (src/effects.ts). */
export const HIDDEN_FILES = [
	".zsh_history", ".bash_history", ".local/share/fish/fish_history", ".python_history", ".node_repl_history",
];
/**
 * Relative to home: files and dirs a tool never changes on its own (SPEC-boundary I.never, V37 at T21): shell startup,
 * git config, login agents, agent settings, configs other programs run, and installed runtimes. They stay readable.
 */
export const NEVER_WRITTEN: readonly string[] = [
	".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".bashrc", ".bash_profile", ".bash_login", ".profile", ".config/fish",
	".gitconfig", ".config/git", "Library/LaunchAgents",
	".claude/settings.json", ".claude/settings.local.json", ".ccs/shared/settings.json",
	".hammerspoon", ".config/herdr", ".config/exmen", ".config/kitty",
	".pyenv/versions", ".volta/tools", ".nvm",
];

/**
 * Where a write through the dangling link at or above p would land: the missing target, resolved as far as it exists.
 * undefined when nothing on p's path is a dangling link.
 */
function destination(p: string): string | undefined {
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
function spellings(p: string): string[] {
	const r = physical(p);
	const d = r === null ? destination(p) : undefined;
	return uniq([p, ...(r !== null ? [r] : d !== undefined ? [d] : [])]);
}

/** Each NEVER_WRITTEN entry under env.home, as spelled and as the file system resolves it (a symlinked entry gives both; a dangling one, the file it would create). */
export function neverWrittenPaths(env: Env): string[] {
	return uniq(NEVER_WRITTEN.flatMap((e) => spellings(path.join(env.home, e))));
}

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

const isDir = (d: string) => {
	try {
		return fs.statSync(d, { throwIfNoEntry: false })?.isDirectory() === true;
	} catch {
		return false;
	}
};
const mtimes = (dirs: string[]) => dirs.map((d) => fs.statSync(d, { throwIfNoEntry: false })?.mtimeMs ?? -1).join(",");

/**
 * list's entries under env.home, each spelled and resolved (a dangling link: the file it would create), folded
 * (foldName). Read again when a tracked dir changed: home, the dirs between home and each entry, and every dir the
 * resolution of an entry that is or passes through a link walks through, so a link retargeted further along its chain
 * is seen too (review F12). Edit and write checks call this on every subject.
 */
function inventory(name: string, list: readonly string[], env: Env): string[] {
	const id = `${name}\0${env.home}`;
	const c = inventories.get(id);
	if (c && c.key === mtimes(c.dirs)) return c.entries;
	const home = real(env.home);
	if (!isDir(env.home)) {
		// A home that does not exist (a test's): every entry is absent, so physical() of each is home resolved plus the
		// entry, and only home appearing changes that. Skips a walk per entry (slow under an automounted /home).
		const entries = uniq(list.flatMap((e) => [path.join(env.home, e), path.join(home, e)]).map(foldName));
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
	const entries = uniq(list.flatMap((e) => spellings(path.join(env.home, e))).map(foldName));
	inventories.set(id, { dirs: tracked, key, entries });
	return entries;
}

/** neverWrittenPaths(env), folded, from the per-home inventory. */
export function neverWrittenEntries(env: Env): string[] {
	return inventory("never", NEVER_WRITTEN, env);
}

const under = (ps: string[], entries: string[]) => ps.some((x) => entries.some((e) => within(x, e)));
const folded = (p: string) => spellings(p).map(foldName);

/**
 * p, or its real path, is at or under a never-written entry. On darwin names compare with the APFS-safe key (foldName):
 * for an entry that does not exist physical() keeps the spelling, so ~/.ZLOGIN or ~/.zſhrc would miss .zlogin or .zshrc,
 * which APFS opens.
 */
export function neverWritten(p: string, env: Env): boolean {
	return under(folded(p), neverWrittenEntries(env));
}

/** p, or its real path, is at or under a HIDDEN_DIRS, HIDDEN_FILES or CREDENTIAL_PATHS entry, spelled or resolved. */
export function underHiddenEntry(p: string, env: Env): boolean {
	return under(folded(p), hiddenEntries(env));
}

const hiddenEntries = (env: Env) => inventory("hidden", [...HIDDEN_DIRS, ...HIDDEN_FILES, ...CREDENTIAL_PATHS], env);

export const NEVER_CHANGED = "path pi-guard never lets a tool change on its own";
export const SECRET_FILE = "secret-like file";

/**
 * Why only a person may approve an edit or write of p, without the classifier seeing the file, and no rule, folder or
 * box grant covers it (SPEC-boundary I.never, V37; review F1, F3, F9): a never-written entry, a credential path, a secret
 * file (isSecretPath, configured locations included) or a hidden entry, as spelled, resolved or through a dangling link.
 */
export function personOnly(p: string, env: Env): string | undefined {
	const ps = spellings(p);
	const keys = ps.map(foldName);
	if (under(keys, neverWrittenEntries(env)) || ps.some((x) => credentialPath(x, env))) return NEVER_CHANGED;
	if (ps.some((x) => isSecretPath(x, env, true)) || under(keys, hiddenEntries(env))) return SECRET_FILE;
	return undefined;
}

const CREDENTIAL_ENV = [...credentialFiles, ...credentialDirs, "KUBECONFIG", "SSH_AUTH_SOCK"];
const SECRET_ENV = /TOKEN|SECRET|PASSW|API_?KEY|CREDENTIAL|(^|_)AUTH(_|$)|AUTHKEY|AUTHORIZATION|OAUTH|SESSION/i;
const SKIP_DIRS = new Set(["node_modules"]);

const real = (p: string) => physical(p) ?? p;
const uniq = (xs: string[]) => [...new Set(xs)];

/**
 * Rule 1 of the hidden list (SPEC-boundary V35): HIDDEN_DIRS, HIDDEN_FILES and CREDENTIAL_PATHS under home, each as spelled and as the file
 * system resolves it. buildPolicy passes the real home, so the box gets the same entries as before.
 */
export function fixedHidden(env: Env): string[] {
	return uniq([...HIDDEN_DIRS, ...HIDDEN_FILES, ...CREDENTIAL_PATHS].flatMap((r) => {
		const h = path.join(env.home, r);
		return [h, path.join(real(env.home), r), real(h)];
	}));
}

/**
 * Rule 2 of the hidden list: the paths credentialFiles, credentialDirs and KUBECONFIG name in penv, and env.gnupgHome,
 * each as spelled and as the file system resolves it.
 */
export function configuredHidden(env: Env, penv: NodeJS.ProcessEnv = env.credentialEnv ?? process.env): string[] {
	const configured = [...credentialFiles, ...credentialDirs, "KUBECONFIG"].flatMap((k) =>
		(penv[k]?.split(k === "KUBECONFIG" ? path.delimiter : "\n") ?? []).map((v) => expandHome(v, env.home)).filter((v): v is string => !!v).map((v) => path.resolve(env.root, v)));
	const gnupg = env.gnupgHome ? [path.resolve(env.root, expandHome(env.gnupgHome, env.home) ?? env.gnupgHome)] : [];
	return uniq([...configured, ...gnupg].flatMap((p) => [p, real(p)]));
}

/**
 * One dir's own entries: the secret files in it and the subdirs a scan enters, with the dir's mtime. Read again when the
 * mtime changed (any process), when a write may have changed it (forgetSecretScan, forgetSecretScansUnder), or when the
 * session starts again (resetSecretScans): a scan of a folder of repos re-reads only changed dirs (trial 01a2637e: 3.7 s
 * before every boxed call).
 */
const dirScans = new Map<string, { files: string[]; dirs: string[]; mtimeMs: number }>();
/** Secret files directly in dir, for the home root, whose full walk would be the whole home. */
const shallowScans = new Map<string, string[]>();

function scanDir(d: string): { files: string[]; dirs: string[] } {
	// A dir's mtime changes when an entry is added, removed or renamed in it, by any process (review 24).
	const mtimeMs = fs.statSync(d, { throwIfNoEntry: false })?.mtimeMs ?? -1;
	const cached = dirScans.get(d);
	if (cached && cached.mtimeMs === mtimeMs) return cached;
	let entries: fs.Dirent[] = [];
	try {
		entries = fs.readdirSync(d, { withFileTypes: true });
	} catch {}
	const out = { files: [] as string[], dirs: [] as string[], mtimeMs };
	for (const e of entries) {
		const p = path.join(d, e.name);
		if (e.isDirectory()) {
			if (!SKIP_DIRS.has(e.name) && !(e.name === "objects" && path.basename(d) === ".git")) out.dirs.push(p);
		} else if (SECRET_BASENAME.some((re) => re.test(e.name))) out.files.push(p);
	}
	dirScans.set(d, out);
	return out;
}

/** Existing files under dir whose basename matches SECRET_BASENAME. Links are not followed; node_modules and .git/objects are skipped. */
function scanSecrets(dir: string): string[] {
	const found: string[] = [];
	const walk = (d: string) => {
		const s = scanDir(d);
		found.push(...s.files);
		for (const c of s.dirs) walk(c);
	};
	walk(dir);
	return found;
}

/** Secret files directly in dir (one level, no recursion): the home root, whose full walk would be the whole home. */
function scanSecretsShallow(dir: string): string[] {
	const cached = shallowScans.get(dir);
	if (cached) return cached;
	let entries: fs.Dirent[] = [];
	try {
		entries = fs.readdirSync(dir, { withFileTypes: true });
	} catch {}
	const found = entries.filter((e) => !e.isDirectory() && SECRET_BASENAME.some((re) => re.test(e.name))).map((e) => path.join(dir, e.name));
	shallowScans.set(dir, found);
	return found;
}

/** Forget dir's own entries and those of every dir above it: a write there may have added a file or a new subdir. */
function forgetUp(dir: string): void {
	for (let d = dir; ; d = path.dirname(d)) {
		dirScans.delete(d);
		shallowScans.delete(d);
		if (d === path.dirname(d)) return;
	}
}

/** A write to file: if its name is a secret name, the scans that could hold it read its dir again (new dirs above it too). */
export function forgetSecretScan(file: string): void {
	if (!SECRET_BASENAME.some((re) => re.test(path.basename(file)))) return;
	forgetUp(path.dirname(file));
}

/** A boxed run could write anywhere under dirs (its roots and writable places): forget every scan there, and the dirs above. */
export function forgetSecretScansUnder(dirs: string[]): void {
	const tops = dirs.map(real);
	for (const d of [...dirScans.keys()]) if (tops.some((t) => d === t || d.startsWith(`${t}/`))) dirScans.delete(d);
	for (const t of tops) forgetUp(t);
}

/** Forget every scan: a new session, or a call that may have written anywhere. */
export function resetSecretScans(): void {
	dirScans.clear();
	shallowScans.clear();
}

/**
 * The root's own .git when it is not a dir: a linked worktree's .git file (rewriting it points git at another repo's
 * config and hooks), or no .git at all (a git init there would give git a config and hooks the box wrote).
 */
function rootGitEntry(root: string): string[] {
	const p = path.join(root, ".git");
	return fs.lstatSync(p, { throwIfNoEntry: false })?.isDirectory() ? [] : [p];
}

/** Spec §8, §12, §14: what a boxed command may touch, from the guard's view of the session. */
export function buildPolicy(env: Env, opts: { caches: boolean; allowExact?: string[]; processEnv?: NodeJS.ProcessEnv; roots?: string[]; scratch?: Scratch }): BoxPolicy {
	const penv = opts.processEnv ?? process.env;
	const home = real(env.home);
	// A run's own roots (runRoots), or the folder pi started in with its live worktrees.
	const project = uniq([real(env.root), ...liveRoots(env).map(real)]);
	const roots = uniq(opts.roots?.map(real) ?? project);
	const underHome = (rels: string[]) => rels.map((r) => real(path.join(home, r)));
	const scratch = scratchRoots(env);
	// With a scratch volume, caches live on it (SCRATCH_ENV): a home cache would be a place on the roots' volume without name rules.
	const caches = opts.scratch ? [opts.scratch.tmp, opts.scratch.cache] : opts.caches ? underHome(BUILD_CACHE_DIRS) : [];
	const exec = uniq([...underHome(EXEC_DIRS), ...(env.pathDirs ?? []).filter((d) => path.isAbsolute(d)).map(real)]);

	// A relative $PATH entry resolves against the cwd, which may be any root. A root itself cannot be read-only.
	const relativePath = (env.pathDirs ?? []).filter((d) => !path.isAbsolute(d)).flatMap((d) => roots.map((r) => path.resolve(r, d))).filter((d) => !roots.includes(d));
	// SPEC-boundary I.never: never-written entries stay readable but read-only, also inside a root such as home.
	const never = neverWrittenPaths({ ...env, home });
	const readOnly = uniq([...roots.flatMap((r) => [...gitControlPaths(r, env).map(real), ...rootGitEntry(r)]), ...exec, ...relativePath, ...never]);

	const secretParents = SECRET_DIRS.map((d) => path.join(home, d.replace(/^\/|\/$/g, "")));
	const listed = [
		...fixedHidden({ ...env, home }),
		...configuredHidden(env, penv).map(real),
		// The whole project, not only the run's roots: a run boxed to a nested repo can still read ../.env.
		...uniq([...roots, ...project]).flatMap(scanSecrets),
		...[...secretParents, path.join(home, ".config")].flatMap(scanSecrets),
		...scanSecretsShallow(home),
	];
	// A sandbox checks the resolved path, so an entry that is or passes through a symlink is hidden by its real path too.
	const hidden = uniq(listed.flatMap((h) => [h, real(h)]));

	const ipcHidden = uniq(
		["/run", "/var/run", penv.XDG_RUNTIME_DIR, penv.SSH_AUTH_SOCK && path.dirname(penv.SSH_AUTH_SOCK)]
			.filter((d): d is string => !!d).flatMap((d) => [d, real(d)]),
	);

	return {
		home,
		roots,
		project,
		// With a scratch volume, /tmp is not writable: a folder moved there would stay on the roots' volume (review 9). The
		// system temp dir stays, with the name rules: Apple's toolchain writes there whatever TMPDIR says (probed: swift
		// build fails without it).
		writable: uniq([...roots, ...(opts.scratch ? scratch.filter((d) => d !== "/private/tmp") : scratch), ...caches]),
		// env.scratch may list the volume's dirs (for the taint logic); they get no name rules.
		shared: opts.scratch ? scratch.filter((d) => d !== opts.scratch?.mount && !d.startsWith(`${opts.scratch?.mount}/`)) : [],
		...(opts.scratch ? { scratch: opts.scratch } : {}),
		readOnly,
		// Only the never-written dirs that exist: a backend may create a missing readOnlyDirs entry on the host.
		readOnlyDirs: uniq([...exec, ...relativePath, ...roots.flatMap((r) => {
			const hooks = gitPaths(r)?.[2];
			return hooks ? [hooks, real(hooks)] : [];
		}), ...never.filter((p) => fs.lstatSync(p, { throwIfNoEntry: false })?.isDirectory())]),
		// Review F9: an exact grant is emitted after the read-only denies and wins there, so it never names a person-only path.
		allowExact: (opts.allowExact ?? []).filter((p) => personOnly(p, env) === undefined),
		hidden,
		hiddenPatterns: SECRET_BASENAME,
		ipcHidden,
		stripEnv: Object.keys(penv).filter((k) => SECRET_ENV.test(k) || CREDENTIAL_ENV.includes(k)),
		network: "none",
	};
}
