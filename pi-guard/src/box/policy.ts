import fs from "node:fs";
import path from "node:path";
import { codeBearingFilenames, codeBearingName, gitControlPaths, gitPaths, settingsDirectories } from "../code-bearing.ts";
import { credentialDirs, credentialFiles, type Env, liveRoots, physical, scratchRoots, SECRET_BASENAME, SECRET_DIRS } from "../effects.ts";
import { expandHome } from "../parse.ts";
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

/** Code-bearing files and settings dirs under root, as paths. A settings dir is listed whole; .git only as a worktree's pointer file. */
function codeBearingIn(root: string): string[] {
	const found: string[] = [];
	const walk = (dir: string, rel: string) => {
		let entries: fs.Dirent[];
		try {
			entries = fs.readdirSync(dir, { withFileTypes: true });
		} catch {
			return;
		}
		for (const e of entries) {
			const p = path.join(dir, e.name);
			const r = rel ? `${rel}/${e.name}` : e.name;
			// A .git dir that is not the root's own (a vendored clone) holds hooks and config git would run.
			if (e.name === ".git" && rel === "" && e.isDirectory()) continue;
			if (e.name === ".git") found.push(p);
			else if (e.isDirectory()) {
				if (codeBearingName(r)) found.push(p);
				else if (!SKIP_DIRS.has(e.name)) walk(p, r);
			} else if (codeBearingName(r)) found.push(p);
		}
	};
	walk(root, "");
	return found;
}

/** Spec §8, §12, §14: what a boxed command may touch, from the guard's view of the session. */
export function buildPolicy(env: Env, opts: { caches: boolean; allowExact?: string[]; processEnv?: NodeJS.ProcessEnv }): BoxPolicy {
	const penv = opts.processEnv ?? process.env;
	const home = real(env.home);
	const roots = uniq([real(env.root), ...liveRoots(env).map(real)]);
	const underHome = (rels: string[]) => rels.map((r) => real(path.join(home, r)));
	const scratch = scratchRoots(env);
	const caches = opts.caches ? underHome(BUILD_CACHE_DIRS) : [];
	const exec = uniq([...underHome(EXEC_DIRS), ...(env.pathDirs ?? []).filter((d) => path.isAbsolute(d)).map(real)]);

	// A relative $PATH entry resolves against the cwd, which may be any root. A root itself cannot be read-only.
	const relativePath = (env.pathDirs ?? []).filter((d) => !path.isAbsolute(d)).flatMap((d) => roots.map((r) => path.resolve(r, d))).filter((d) => !roots.includes(d));
	const readOnly = uniq([...roots.flatMap((r) => [...gitControlPaths(r, env).map(real), ...codeBearingIn(r)]), ...exec, ...relativePath]);

	const configured = [...credentialFiles, ...credentialDirs, "KUBECONFIG"].flatMap((k) =>
		(penv[k]?.split(k === "KUBECONFIG" ? path.delimiter : "\n") ?? []).map((v) => expandHome(v, env.home)).filter((v): v is string => !!v).map((v) => real(path.resolve(env.root, v))));
	const gnupg = env.gnupgHome ? [real(path.resolve(env.root, expandHome(env.gnupgHome, env.home) ?? env.gnupgHome))] : [];
	const secretParents = SECRET_DIRS.map((d) => path.join(home, d.replace(/^\/|\/$/g, "")));
	const listed = [
		...[...HIDDEN_DIRS, ...HIDDEN_FILES].map((r) => path.join(home, r)),
		...configured,
		...gnupg,
		...roots.flatMap(scanSecrets),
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
		writable: uniq([...roots, ...scratch, ...caches]),
		readOnly,
		readOnlyDirs: uniq([...exec, ...relativePath, ...roots.flatMap((r) => {
			const hooks = gitPaths(r)?.[2];
			return hooks ? [hooks, real(hooks)] : [];
		})]),
		denyCreate: uniq([...codeBearingFilenames, ...[...settingsDirectories].map((d) => d.toLowerCase())]),
		allowExact: opts.allowExact ?? [],
		hidden,
		hiddenPatterns: SECRET_BASENAME,
		ipcHidden,
		stripEnv: Object.keys(penv).filter((k) => SECRET_ENV.test(k) || CREDENTIAL_ENV.includes(k)),
		network: "none",
	};
}
