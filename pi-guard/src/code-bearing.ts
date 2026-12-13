import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { type Env, physical, within, writeTargets } from "./effects.ts";
import { expandHome, type SimpleCommand, resolveIn } from "./parse.ts";

export const settingsDirectories = new Set([".cursor", ".git", ".pi", ".claude", ".vscode", ".husky", ".githooks"]);
export const codeBearingFilenames = new Set([
	".envrc", "package.json", "package-lock.json", "npm-shrinkwrap.json", "bun.lock", "bun.lockb", "yarn.lock", "pnpm-lock.yaml",
	"cargo.toml", "cargo.lock", "pyproject.toml", "poetry.lock", "uv.lock", "package.swift", "package.resolved", "go.mod", "go.sum",
	"makefile", "gnumakefile", "justfile", "build.rs", "setup.py", "conftest.py",
	"gemfile", "gemfile.lock", "rakefile", "composer.json", "composer.lock", "cmakelists.txt", "meson.build",
	"build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "gradlew", "pom.xml", "mix.exs",
	"deno.json", "deno.jsonc", "taskfile.yml", "tox.ini", "noxfile.py", "setup.cfg", "mise.toml", ".tool-versions",
	".npmrc", ".yarnrc", ".yarnrc.yml",
	"agents.md", "claude.md", "gemini.md", ".cursorrules", ".windsurfrules", ".swcrc", "nodemon.json",
]);

/** Files that package managers, builds, tests or local tools can act on before commit. */
export function codeBearingName(file: string): boolean {
	const parts = file.toLowerCase().split("/");
	const basename = parts[parts.length - 1];
	if (basename === "copilot-instructions.md" && parts.at(-2) === ".github") return true;
	if (/^(?:ts|js)config.*\.json$|^\.(?:babelrc|eslintrc)|^babel\.config\.|^\.prettierrc\.[cm]?js$/.test(basename)) return true;
	return codeBearingFilenames.has(basename) || /\.(?:gemspec|cmake|config\.[mc]?[jt]s)$/.test(basename) || parts.some((part) => settingsDirectories.has(part));
}

/**
 * A protected path in a box root, given root-relative with "/": a code-bearing name outside node_modules, and not the
 * root's own .git dir (its control paths are listed literally, so git keeps working). A nested repo's .git is protected.
 */
export function protectedRel(rel: string): boolean {
	// APFS ignores case the Unicode way: "ſetup.py" (long s) opens setup.py. NFKC plus upper-then-lower folds at least as much.
	const folded = rel.normalize("NFKC").toUpperCase().toLowerCase();
	if (folded === ".git" || folded.startsWith(".git/")) return false;
	return codeBearingName(folded) && !rel.split("/").includes("node_modules");
}

/** Git pathspecs (glob, any case) matching at least every protectedRel file; callers filter the result with protectedRel. */
export function protectedPathspecs(): string[] {
	const any = (p: string) => `:(glob,icase)**/${p}`;
	return [
		...[...codeBearingFilenames].map(any),
		...["*.cmake", "*.gemspec", "*.config.*", "tsconfig*.json", "jsconfig*.json", ".babelrc*", ".eslintrc*", "babel.config.*", ".prettierrc.*", ".github/copilot-instructions.md"].map(any),
		...[...settingsDirectories].filter((d) => d !== ".git").map((d) => any(`${d}/**`)),
		// Git matches bytes: "ſetup.py" opens setup.py on APFS but no icase pattern lists it. Every non-ASCII name goes to protectedRel.
		":(glob)**/*[![:print:]]*",
		// Lists every ignored nested repo (as "dir/"), so a caller can refuse or move it.
		":(glob)**/.git",
		":(exclude,glob)**/node_modules/**",
	];
}

export interface CodeBearingSnapshot {
	files: Map<string, boolean>;
	dirs?: string[] | null;
}

/** One synchronous decision or card render, so edits to config or symlinks apply on the next call. */
export function withCodeBearingSnapshot(env: Env): Env {
	return env.codeBearingSnapshot ? env : { ...env, codeBearingSnapshot: { files: new Map() } };
}

/** Git resolves relative hooks paths, included config and separate gitdirs for each worktree. */
/** The git dir, common dir and hooks dir of the repo holding root; undefined when root is in no repo, null when git fails. */
export function gitPaths(root: string): [gitDir: string, commonDir: string, hooksDir: string] | null | undefined {
	let dir = root;
	while (dir !== path.dirname(dir) && !fs.existsSync(path.join(dir, ".git"))) dir = path.dirname(dir);
	if (!fs.existsSync(path.join(dir, ".git"))) return undefined;
	const lookup = spawnSync("git", ["-c", "core.fsmonitor=false", "-C", root, "rev-parse", "--path-format=absolute", "--absolute-git-dir", "--git-common-dir", "--git-path", "hooks"], { encoding: "utf8", timeout: 1500 });
	const paths = lookup.stdout?.replace(/\n$/, "").split("\n");
	if (lookup.status !== 0 || paths?.length !== 3 || !paths.every(p => path.isAbsolute(p))) return null;
	return paths as [string, string, string];
}

/** The files and dirs, existing or not, through which git runs code for root: hooks dir, config, config.worktree, included configs, modules and a worktree's admin links. */
export function gitControlPaths(root: string, env: Env): string[] {
	const found = gitPaths(root);
	if (!found) return [];
	const [gitDir, commonDir, hooksDir] = found;
	const out = new Set([hooksDir, path.join(commonDir, "config"), path.join(gitDir, "config.worktree")]);
	// commondir or gitdir in a git dir points git at another repo's config, so they are read-only even where git has none:
	// in this git dir, and in the admin dir of every worktree of the repo (each one's config.worktree too).
	for (const n of ["commondir", "gitdir"]) out.add(path.join(gitDir, n));
	let admins: string[] = [];
	try {
		admins = fs.readdirSync(path.join(commonDir, "worktrees"));
	} catch {}
	for (const a of admins) for (const n of ["commondir", "gitdir", "config.worktree"]) out.add(path.join(commonDir, "worktrees", a, n));
	// Planting modules/<name> for a declared but uninitialised submodule could be reused by a later submodule update.
	out.add(path.join(commonDir, "modules"));
	// Missing targets count: a boxed command must not create a hooks dir or include file that git then runs.
	const listed = spawnSync("git", ["-c", "core.fsmonitor=false", "--git-dir", gitDir, "config", "--local", "--show-origin", "--includes", "--list", "-z"], { encoding: "utf8", timeout: 1500 });
	const entries = listed.status === 0 ? listed.stdout.split("\0") : [];
	for (let i = 0; i + 1 < entries.length; i += 2) {
		const origin = path.resolve(gitDir, entries[i].replace(/^file:/, ""));
		out.add(origin);
		const [key, ...value] = entries[i + 1].split("\n");
		if (/^include(if\..*)?\.path$/i.test(key) && value.length) out.add(path.resolve(path.dirname(origin), expandHome(value.join("\n"), env.home) ?? value.join("\n")));
	}
	for (const module of submoduleGitDirs(path.join(commonDir, "modules"))) {
		for (const n of ["hooks", "config", "config.worktree"]) out.add(path.join(module, n));
	}
	return [...out].flatMap(p => [...new Set([p, physical(p) ?? p])]);
}

/** The git dirs under a modules dir, nested ones included: a dir holding HEAD is one, any other is a name prefix. */
function submoduleGitDirs(modules: string): string[] {
	let names: fs.Dirent[];
	try {
		names = fs.readdirSync(modules, { withFileTypes: true });
	} catch {
		return [];
	}
	return names.filter(e => e.isDirectory()).flatMap(e => {
		const dir = path.join(modules, e.name);
		return fs.existsSync(path.join(dir, "HEAD")) ? [dir, ...submoduleGitDirs(path.join(dir, "modules"))] : submoduleGitDirs(dir);
	});
}

function gitReviewDirs(env: Env): string[] | null {
	const dirs = new Set<string>();
	const roots = new Set([env.root, ...(env.roots ?? [])].filter(root => fs.existsSync(root)).map(root => physical(root) ?? root));
	for (const root of roots) {
		const paths = gitPaths(root);
		if (paths === undefined) continue;
		if (paths === null) return null;
		for (const p of paths) {
			dirs.add(p);
			dirs.add(physical(p) ?? p);
		}
	}
	return [...dirs];
}

/** A bare repository or a linked worktree admin directory can have any name, even outside the project. */
function insideGitAdmin(file: string): boolean {
	for (let dir = path.dirname(file); dir !== path.dirname(dir); dir = path.dirname(dir)) {
		if (fs.existsSync(path.join(dir, "HEAD")) && (fs.existsSync(path.join(dir, "commondir")) ||
			(fs.existsSync(path.join(dir, "objects")) && fs.existsSync(path.join(dir, "refs"))))) return true;
	}
	return false;
}

export function isCodeBearingPath(file: string, env?: Env, resolved?: string | null): boolean {
	if (codeBearingName(file)) return true;
	if (!env) return false;
	const snapshot = env.codeBearingSnapshot;
	const known = snapshot?.files.get(file);
	if (known !== undefined) return known;
	const real = resolved === undefined ? physical(file) : resolved;
	const dirs = snapshot?.dirs === undefined ? gitReviewDirs(env) : snapshot.dirs;
	if (snapshot) snapshot.dirs = dirs;
	const review = real === null || codeBearingName(real) || dirs === null || dirs.some(dir => within(file, dir) || within(real, dir)) ||
		insideGitAdmin(file) || (real !== file && insideGitAdmin(real));
	snapshot?.files.set(file, review);
	return review;
}

const outputFlags: Record<string, string[]> = {
	sort: ["-o", "--output"], git: ["--output"], curl: ["-o", "--output"],
	wget: ["-O", "--output-document"], tree: ["-o"], find: ["-fprint", "-fprint0", "-fprintf"],
};

/** Shell writes have no file before/after image to send for per-edit review. */
export function codeBearingWrite(c: SimpleCommand, env: Env): boolean {
	const targets = writeTargets(c, env);
	if (c.program === "sed" && c.args.some(a => /^-[^-]*i/.test(a) || a.startsWith("--in-place"))) {
		for (const a of c.args) if (!a.startsWith("-")) targets.push(resolveIn(c.cwd, a, env.home));
	}
	// Programs with an output option can also write without shell redirection.
	for (const flag of Object.hasOwn(outputFlags, c.program) ? outputFlags[c.program] : []) {
		for (let i = 0; i < c.args.length; i++) {
			const a = c.args[i];
			const value = a === flag ? c.args[i + 1] : a.startsWith(flag + "=") ? a.slice(flag.length + 1) :
				flag.length === 2 && a.startsWith(flag) ? a.slice(2) : undefined;
			if (value !== undefined) targets.push(resolveIn(c.cwd, value, env.home));
		}
	}
	if (c.program === "uniq" || c.program === "xxd") {
		const files = c.args.filter(a => !a.startsWith("-"));
		if (files.length >= 2) targets.push(resolveIn(c.cwd, files[files.length - 1], env.home));
	}
	if (!targets.length) return false;
	// resolveIn normalizes ".." lexically. The shell may traverse a symlink before stepping back.
	for (const word of [...c.args, ...c.redirects.map(r => r.word ?? "")]) {
		if (!word.split("/").includes("..")) continue;
		const expanded = expandHome(word, env.home);
		if (!expanded || !c.cwd) return true;
		const raw = path.isAbsolute(expanded) ? expanded : `${c.cwd}/${expanded}`;
		const actual = physical(raw);
		if (actual === null || isCodeBearingPath(actual, env)) return true;
	}
	return targets.some(p => p !== null && isCodeBearingPath(p, env));
}
