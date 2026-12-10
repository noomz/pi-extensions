import fs from "node:fs";
import path from "node:path";
import { gitControlPaths, gitPaths } from "../code-bearing.ts";
import { credentialDirs, credentialFiles, type Env, liveRoots, physical, scratchRoots, SECRET_BASENAME, SECRET_DIRS } from "../effects.ts";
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
	".config/google-chrome", ".config/chromium", ".config/github-copilot",
];
/** Relative to home: credential files a basename pattern or scan would miss, and shell and REPL history. */
const HIDDEN_FILES = [
	".netrc", ".git-credentials",
	".claude/.credentials.json", ".gemini/oauth_creds.json", ".codex/auth.json", ".local/share/opencode/auth.json",
	".zsh_history", ".bash_history", ".local/share/fish/fish_history", ".python_history", ".node_repl_history",
];
const CREDENTIAL_ENV = [...credentialFiles, ...credentialDirs, "KUBECONFIG", "SSH_AUTH_SOCK"];
const SECRET_ENV = /TOKEN|SECRET|PASSW|API_?KEY|CREDENTIAL|(^|_)AUTH(_|$)|AUTHKEY|AUTHORIZATION|OAUTH|SESSION/i;
const SKIP_DIRS = new Set(["node_modules"]);

const real = (p: string) => physical(p) ?? p;
const uniq = (xs: string[]) => [...new Set(xs)];

/** Secret files by dir, scanned once and kept until a write touches a secret basename (see forgetSecretScan). */
const scans = new Map<string, string[]>();

/** Existing files under dir whose basename matches SECRET_BASENAME. Links are not followed; node_modules and .git/objects are skipped. */
function scanSecrets(dir: string): string[] {
	const cached = scans.get(dir);
	if (cached) return cached;
	const found: string[] = [];
	const walk = (d: string) => {
		let entries: fs.Dirent[];
		try {
			entries = fs.readdirSync(d, { withFileTypes: true });
		} catch {
			return;
		}
		for (const e of entries) {
			const p = path.join(d, e.name);
			if (e.isDirectory()) {
				if (!SKIP_DIRS.has(e.name) && !(e.name === "objects" && path.basename(d) === ".git")) walk(p);
			} else if (SECRET_BASENAME.some((re) => re.test(e.name))) found.push(p);
		}
	};
	walk(dir);
	scans.set(dir, found);
	return found;
}

/** Secret files directly in dir (one level, no recursion): the home root, whose full walk would be the whole home. */
function scanSecretsShallow(dir: string): string[] {
	const key = `shallow:${dir}`;
	const cached = scans.get(key);
	if (cached) return cached;
	let entries: fs.Dirent[] = [];
	try {
		entries = fs.readdirSync(dir, { withFileTypes: true });
	} catch {}
	const found = entries.filter((e) => !e.isDirectory() && SECRET_BASENAME.some((re) => re.test(e.name))).map((e) => path.join(dir, e.name));
	scans.set(key, found);
	return found;
}

/** A write touched file: forget the scans when its basename names a secret, so the next policy sees it. */
export function forgetSecretScan(file: string): void {
	if (SECRET_BASENAME.some((re) => re.test(path.basename(file)))) scans.clear();
}

/** Forget every scan: a new session may have new secret files. */
export function resetSecretScans(): void {
	scans.clear();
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
	const readOnly = uniq([...roots.flatMap((r) => [...gitControlPaths(r, env).map(real), ...rootGitEntry(r)]), ...exec, ...relativePath]);

	const configured = [...credentialFiles, ...credentialDirs, "KUBECONFIG"].flatMap((k) =>
		(penv[k]?.split(k === "KUBECONFIG" ? path.delimiter : "\n") ?? []).map((v) => expandHome(v, env.home)).filter((v): v is string => !!v).map((v) => real(path.resolve(env.root, v))));
	const gnupg = env.gnupgHome ? [real(path.resolve(env.root, expandHome(env.gnupgHome, env.home) ?? env.gnupgHome))] : [];
	const secretParents = SECRET_DIRS.map((d) => path.join(home, d.replace(/^\/|\/$/g, "")));
	const listed = [
		...[...HIDDEN_DIRS, ...HIDDEN_FILES].map((r) => path.join(home, r)),
		...configured,
		...gnupg,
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
		readOnlyDirs: uniq([...exec, ...relativePath, ...roots.flatMap((r) => {
			const hooks = gitPaths(r)?.[2];
			return hooks ? [hooks, real(hooks)] : [];
		})]),
		allowExact: opts.allowExact ?? [],
		hidden,
		hiddenPatterns: SECRET_BASENAME,
		ipcHidden,
		stripEnv: Object.keys(penv).filter((k) => SECRET_ENV.test(k) || CREDENTIAL_ENV.includes(k)),
		network: "none",
	};
}
