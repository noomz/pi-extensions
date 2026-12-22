import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gitControlPaths, gitPaths } from "../code-bearing.ts";
import { configuredCredentials, credentialDirs, credentialFiles, CREDENTIAL_PATHS, credentialPath, type Env, foldName, inventory, isSecretPath, liveRoots, physical, scratchRoots, SECRET_BASENAME, SECRET_DIRS, spellings, statOf, within } from "../effects.ts";
import { MARKER_HOME_REL } from "../door/places.ts";
import { socketAllows } from "./sockets.ts";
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
	// T23 (I.door, D2): the door's home: its client, sockets and program links. src/door/places.ts DOOR_HOME_REL.
	".local/state/pi-guard",
];

/**
 * Relative to home: folders only pi-guard writes, kept out of NEVER_WRITTEN (SPEC-boundary I.door, D2, review F3). The run
 * markers: the box writes its own run's probe by an exact allow, which the final never block would beat. So no wall card
 * offers them (containsNever), the file tools never write them (neverListEntry, personOnly), and the profile denies the
 * box reading them and writing anything there but its own probe (seatbeltProfile, policy.door.markerRoot).
 */
export const DOOR_PRIVATE: readonly string[] = [MARKER_HOME_REL];
const doorPrivate = (env: Env) => inventory("door-private", DOOR_PRIVATE, env);

/** pi's package sources that are not local paths (its isLocalPath, src/utils/paths.ts of pi-coding-agent). */
const REMOTE_SOURCE = /^(npm|git|github|http|https|ssh|builtin):/;
const piCode = new Map<string, { mtimeMs: number; paths: string[]; folded: string[]; warning?: string }>();

/**
 * SPEC-boundary I.never (T22, G15): every local path pi loads code from, read from ~/.pi/agent/settings.json as pi reads
 * it: packages (a string, or an object with a source) and extensions (strings). A local entry is one pi's isLocalPath
 * accepts: not npm:, git:, github:, http(s):, ssh: or builtin:. "~" and "~/" expand to home, file:// URLs become paths,
 * a relative entry resolves against ~/.pi/agent (pi's base dir for the user scope). Each as spelled and resolved. Read
 * again when the file's mtime changes; a missing file gives none, a broken one none and a warning.
 */
export function piCodePaths(env: Env): { paths: string[]; folded: string[]; warning?: string } {
	const agent = path.join(env.home, ".pi", "agent");
	const file = path.join(agent, "settings.json");
	const mtimeMs = statOf(file)?.mtimeMs ?? -1;
	const cached = piCode.get(env.home);
	if (cached && cached.mtimeMs === mtimeMs) return cached;
	let out: { mtimeMs: number; paths: string[]; folded: string[]; warning?: string } = { mtimeMs, paths: [], folded: [] };
	if (mtimeMs !== -1) {
		try {
			const s = JSON.parse(fs.readFileSync(file, "utf8")) as { packages?: unknown; extensions?: unknown };
			const list = (v: unknown) => (Array.isArray(v) ? v : []);
			const sources = [
				...list(s.packages).map((p) => (typeof p === "string" ? p : p && typeof p === "object" && typeof (p as { source?: unknown }).source === "string" ? (p as { source: string }).source : undefined)),
				...list(s.extensions).map((p) => (typeof p === "string" ? p : undefined)),
			];
			// Gemini review of P1.3, finding 13: each entry resolved (no trailing slash: within() and Seatbelt's subpath
			// would miss everything under "~/dev/ext/"), and one entry pi-guard cannot read costs only that entry.
			const bad: string[] = [];
			const local = sources.filter((x): x is string => x !== undefined && x.trim() !== "" && !REMOTE_SOURCE.test(x.trim())).flatMap((x) => {
				const t = x.trim();
				try {
					if (t === "~") return [env.home];
					if (t.startsWith("~/")) return [path.resolve(env.home, t.slice(2))];
					if (/^file:\/\//.test(t)) return [path.resolve(fileURLToPath(t))];
					return [path.resolve(agent, t)];
				} catch {
					bad.push(t.slice(0, 80));
					return [];
				}
			});
			const paths = uniq(local.flatMap(spellings));
			out = { mtimeMs, paths, folded: uniq(paths.map(foldName)), ...(bad.length ? { warning: `pi-guard: cannot read ${bad.length} entr${bad.length === 1 ? "y" : "ies"} of ${file} (${bad.join(", ")}); ${bad.length === 1 ? "it is" : "they are"} not on the never-written list this session.` } : {}) };
		} catch (e) {
			out = { mtimeMs, paths: [], folded: [], warning: `pi-guard: cannot read the paths pi loads code from in ${file} (${String(e).slice(0, 120)}); they are not on the never-written list this session.` };
		}
	}
	piCode.set(env.home, out);
	return out;
}

/** Each NEVER_WRITTEN entry under env.home and each path pi loads code from, as spelled and as the file system resolves it (a symlinked entry gives both; a dangling one, the file it would create). */
export function neverWrittenPaths(env: Env): string[] {
	return uniq([...NEVER_WRITTEN.flatMap((e) => spellings(path.join(env.home, e))), ...piCodePaths(env).paths]);
}

/** neverWrittenPaths(env), folded: the home entries from the per-home inventory, the paths pi loads code from by their own cache. */
export function neverWrittenEntries(env: Env): string[] {
	const pi = piCodePaths(env).folded;
	const home = inventory("never", NEVER_WRITTEN, env);
	return pi.length ? [...home, ...pi] : home;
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

/** HIDDEN_DIRS, HIDDEN_FILES and CREDENTIAL_PATHS under home, spelled and resolved, folded (cached per home). */
export const hiddenEntries = (env: Env) => inventory("hidden", [...HIDDEN_DIRS, ...HIDDEN_FILES, ...CREDENTIAL_PATHS], env);

/**
 * SPEC-boundary I.never, V37: the never-list entry p is at or under, named as the person reads it ("~/.ssh"), and which
 * list: never written (NEVER_WRITTEN) or never read (the box's hidden list: HIDDEN_DIRS, HIDDEN_FILES, CREDENTIAL_PATHS
 * and the configured credential locations). Project secret-named files are in neither (I.never).
 */
export function neverListEntry(p: string, env: Env): { list: "never written" | "never read"; entry: string } | undefined {
	const keys = folded(p);
	// The cached inventories answer the common miss; only a hit walks the lists for the entry's name.
	const configured = configuredHidden(env);
	// I.never: folders that hold programs the machine runs are never written, by the box (buildPolicy's never set) and by
	// the file tools alike (V35; Gemini review of P1.3, finding 6). "/" on $PATH would name every file: left to the box.
	const pathDirs = (env.pathDirs ?? []).filter((d) => path.isAbsolute(d) && d !== "/");
	const execs = [...inventory("exec", EXEC_DIRS, env), ...pathDirs.map(foldName)];
	if (!under(keys, neverWrittenEntries(env)) && !under(keys, doorPrivate(env)) && !under(keys, hiddenEntries(env)) && !configured.some((c) => under(keys, spellings(c).map(foldName))) && !under(keys, execs)) return undefined;
	const home = (rel: string) => `~/${rel}`;
	for (const rel of [...NEVER_WRITTEN, ...DOOR_PRIVATE]) if (under(keys, spellings(path.join(env.home, rel)).map(foldName))) return { list: "never written", entry: home(rel) };
	for (const p of piCodePaths(env).paths) if (under(keys, [foldName(p)])) return { list: "never written", entry: within(p, env.home) ? home(path.relative(env.home, p)) : p };
	for (const rel of EXEC_DIRS) if (under(keys, spellings(path.join(env.home, rel)).map(foldName))) return { list: "never written", entry: home(rel) };
	for (const d of pathDirs) if (under(keys, [foldName(d)])) return { list: "never written", entry: `${d} (on $PATH)` };
	for (const rel of [...HIDDEN_DIRS, ...HIDDEN_FILES, ...CREDENTIAL_PATHS]) if (under(keys, spellings(path.join(env.home, rel)).map(foldName))) return { list: "never read", entry: home(rel) };
	for (const c of configured) if (under(keys, spellings(c).map(foldName))) return { list: "never read", entry: c };
	return undefined;
}

/**
 * SPEC-boundary I.wall, V37 (T22): a folder a wall card may not offer. At or under dir there is a never-written or
 * never-read entry, an exec dir (EXEC_DIRS, $PATH), pi's own folder (~/.pi/agent) or a configured credential location;
 * or dir is the home folder or above it. Names compare folded over spellings, as neverWritten does.
 */
export function containsNever(dir: string, env: Env): boolean {
	const ds = folded(dir);
	const holds = (entries: string[]) => entries.some((e) => ds.some((d) => within(e, d)));
	if ([env.home, real(env.home)].map(foldName).some((h) => ds.some((d) => within(h, d)))) return true;
	if (holds(neverWrittenEntries(env)) || holds(hiddenEntries(env))) return true;
	// Review F3: the marker root, a folder holding it, and any folder under it (another session's markers).
	const priv = doorPrivate(env);
	if (holds(priv) || ds.some((d) => priv.some((e) => within(d, e)))) return true;
	const extra = [...EXEC_DIRS.map((r) => path.join(env.home, r)), ...(env.pathDirs ?? []).filter((d) => path.isAbsolute(d)), path.join(env.home, ".pi", "agent"), ...configuredHidden(env)];
	return holds(extra.flatMap((p) => spellings(p).map(foldName)));
}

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
	if (under(keys, neverWrittenEntries(env)) || under(keys, doorPrivate(env)) || ps.some((x) => credentialPath(x, env))) return NEVER_CHANGED;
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
		// Codex review 2, C5: a linked entry gives its target, a dangling one the file a write through it would create.
		return [h, path.join(real(env.home), r), ...spellings(h)];
	}));
}

/**
 * Rule 2 of the hidden list: the configured credential locations (configuredCredentials: credentialFiles, credentialDirs
 * and KUBECONFIG in penv, and env.gnupgHome), each as written, lexically and as the OS opens it (Codex review 2, C1).
 */
export function configuredHidden(env: Env, penv: NodeJS.ProcessEnv = env.credentialEnv ?? process.env): string[] {
	return uniq(configuredCredentials(env, penv).flatMap((c) => c.places).filter((p) => path.resolve(p) === p));
}

/** The rule 2 locations that are dirs (credentialDirs, GNUPGHOME): grep is refused at or above them (Codex review 2, C6). */
export function configuredHiddenDirs(env: Env, penv: NodeJS.ProcessEnv = env.credentialEnv ?? process.env): string[] {
	return uniq(configuredCredentials(env, penv).filter((c) => c.directory).flatMap((c) => c.places).filter((p) => path.resolve(p) === p));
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
	const mtimeMs = statOf(d)?.mtimeMs ?? -1;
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
 * config and hooks), or no .git at all (a git init there would give git a config and hooks the box wrote). T28 (B33):
 * also a .git dir git rejects (no HEAD, say): gitControlPaths finds nothing in it, yet a HEAD written later would make
 * git run the hooks and config the box wrote, so the whole dir is read-only.
 */
function rootGitEntry(root: string, controlFound: boolean): string[] {
	const p = path.join(root, ".git");
	return statOf(p, true)?.isDirectory() && controlFound ? [] : [p];
}

/** Spec §8, §12, §14: what a boxed command may touch, from the guard's view of the session. */
export function buildPolicy(env: Env, opts: { caches: boolean; allowExact?: string[]; processEnv?: NodeJS.ProcessEnv; roots?: string[]; checkpointRoots?: string[]; scratch?: Scratch; sockets?: string[] }): BoxPolicy {
	const penv = opts.processEnv ?? process.env;
	const home = real(env.home);
	// A run's own roots (runRoots), or the session's folders: its Boundary's on Seatbelt (T22, none outside a repo), else
	// the folder pi started in with its live worktrees.
	const folders = uniq(env.boundaryFolders ? env.boundaryFolders.map(real) : [real(env.root), ...liveRoots(env).map(real)]);
	// Where secrets are scanned and secret names hidden: the folders and the folder pi started in, also outside a repo,
	// where the Boundary has no folder but a65ce6c hid its secrets all the same (Gemini review of P1.2, finding 4).
	const project = uniq([real(env.root), ...folders]);
	const roots = uniq(opts.roots?.map(real) ?? folders);
	const underHome = (rels: string[]) => rels.map((r) => real(path.join(home, r)));
	const scratch = scratchRoots(env);
	// With a scratch volume, caches live on it (SCRATCH_ENV): a home cache would be a place on the roots' volume without name rules.
	const caches = opts.scratch ? [opts.scratch.tmp, opts.scratch.cache] : opts.caches ? underHome(BUILD_CACHE_DIRS) : [];
	const exec = uniq([...underHome(EXEC_DIRS), ...(env.pathDirs ?? []).filter((d) => path.isAbsolute(d)).map(real)]);

	// A relative $PATH entry resolves against the cwd, which may be any root. A root itself cannot be read-only.
	const relativePath = (env.pathDirs ?? []).filter((d) => !path.isAbsolute(d)).flatMap((d) => roots.map((r) => path.resolve(r, d))).filter((d) => !roots.includes(d));
	// SPEC-boundary I.never: never-written entries stay readable but read-only, also inside a root such as home.
	const never = neverWrittenPaths({ ...env, home });
	// SPEC-boundary I.never, V37 (T22): denied after every allow of the profile (exact grants and session folders too).
	const neverDenied = uniq([...never, ...exec, ...relativePath]);
	const readOnly = uniq([
		...roots.flatMap((r) => {
			const control = gitControlPaths(r, env);
			return [...control.map(real), ...rootGitEntry(r, control.length > 0)];
		}),
		...exec,
		...relativePath,
		...never,
	]);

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

	const undo = opts.checkpointRoots?.map(real);
	return {
		home,
		roots,
		checkpointRoots: undo ? roots.filter((r) => undo.includes(r)) : roots,
		project,
		// With a scratch volume, /tmp is not writable: a folder moved there would stay on the roots' volume (review 9). The
		// system temp dir stays, with the name rules: Apple's toolchain writes there whatever TMPDIR says (probed: swift
		// build fails without it).
		writable: uniq([...roots, ...(opts.scratch ? scratch.filter((d) => d !== "/private/tmp") : scratch), ...caches]),
		// env.scratch may list the volume's dirs (for the taint logic); they get no name rules.
		shared: opts.scratch ? scratch.filter((d) => d !== opts.scratch?.mount && !d.startsWith(`${opts.scratch?.mount}/`)) : [],
		...(opts.scratch ? { scratch: opts.scratch } : {}),
		readOnly,
		never: neverDenied,
		// Only the never-written dirs that exist: a backend may create a missing readOnlyDirs entry on the host.
		readOnlyDirs: uniq([...exec, ...relativePath, ...roots.flatMap((r) => {
			const hooks = gitPaths(r)?.[2];
			return hooks ? [hooks, real(hooks)] : [];
		}), ...never.filter((p) => statOf(p, true)?.isDirectory())]),
		// Review F9: an exact grant is emitted after the read-only denies and wins there, so it never names a person-only path.
		allowExact: (opts.allowExact ?? []).filter((p) => personOnly(p, env) === undefined),
		hidden,
		hiddenPatterns: SECRET_BASENAME,
		ipcHidden,
		// T23 P2.4 (V20): the session's answered sockets, each re-checked here: a door-only or hidden one never reaches a profile.
		...(opts.sockets?.length ? { sockets: socketAllows(opts.sockets, env, penv).filter((s) => !hidden.some((h) => within(s, h))) } : {}),
		stripEnv: Object.keys(penv).filter((k) => SECRET_ENV.test(k) || CREDENTIAL_ENV.includes(k)),
		network: "none",
	};
}
