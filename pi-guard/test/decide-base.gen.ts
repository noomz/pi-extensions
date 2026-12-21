/**
 * Writes test/fixtures/decide-base.json: for every bash command in the bench corpus and the test files, the authority
 * analyse() gave it at a base commit, with a clean session and with one that read a secret. decide-base.test.ts checks
 * that no command gets more now (SPEC-decidable V17: never less protected). Regenerate only to move the base on
 * purpose, from the package directory:
 *
 *   bun test/decide-base.gen.ts [commit]
 *
 * The commit (aeb7e07, the V17 baseline named in SPEC-decidable §C on 2026-12-17, by default) must be in local history.
 *
 * It also writes "files" rows: for edit and write of each path in a fixture home and project (fileCorpus), with no
 * rules and with an allow rule for every path, the base's projectFileReview() and gateOf() answers. The file-tool
 * differential in decide-base.test.ts checks that none is looser now.
 */
import { execSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type * as decide from "../src/decide.ts";
import type * as effects from "../src/effects.ts";
import type * as gate from "../src/gate.ts";
import type * as monitor from "../src/monitor.ts";
import type * as trustedDirs from "../src/trusted-dirs.ts";

export const FIXTURE = path.join(import.meta.dir, "fixtures", "decide-base.json");
export const env = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
export type Mods = { decide: typeof decide; effects: typeof effects; monitor: typeof monitor };
/** "deny", "ask", or "allow:" and the authority letters: r secret read, w write, o write outside or destructive, n network or another host. */
export type Authority = string;
export interface Fixture {
	base: string;
	authority: [command: string, clean: Authority, tainted: Authority][];
	files?: FileRow[];
}
/** An edit or write at the base: projectFileReview()'s by (or "none"), and gateOf()'s covered and jevMayAllow. */
export type FileRow = [tool: "edit" | "write", path: string, rules: "none" | "allow", review: string, covered: boolean, jevMayAllow: boolean];
export type FileMods = { gate: typeof gate; trustedDirs: typeof trustedDirs };

/**
 * Home-relative entries of SPEC-boundary I.never at T21, written out because the base exports neither list
 * (never-written, then credential paths).
 */
const NEVER_WRITTEN = [
	".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".bashrc", ".bash_profile", ".bash_login", ".profile", ".config/fish",
	".gitconfig", ".config/git", "Library/LaunchAgents",
	".claude/settings.json", ".claude/settings.local.json", ".ccs/shared/settings.json",
	".hammerspoon", ".config/herdr", ".config/exmen", ".config/kitty",
	".pyenv/versions", ".volta/tools", ".nvm",
];
const CREDENTIAL_PATHS = [
	".cargo/credentials.toml", ".config/rclone/rclone.conf", ".config/gws/client_secret.json", "Library/Preferences/.wrangler/config/default.toml", ".azure",
	".git-credentials", ".claude/.credentials.json", ".gemini/oauth_creds.json", ".codex/auth.json", ".local/share/opencode/auth.json", ".netrc",
];
/** Paths as written in the fixture: "./" is the project, "~/" the home. Some exist (made by fileCorpus), the rest do not. */
export const FILE_PATHS = [
	"./src/a.ts", "./.env", "./.git/config",
	...NEVER_WRITTEN.map((e) => `~/${e}`), ...CREDENTIAL_PATHS.map((e) => `~/${e}`),
	"~/.config/fish/config.fish", "~/notes/a.txt", "/tmp/x",
];
const MADE_FILES = ["proj/src/a.ts", "proj/.env", ".zshrc", ".config/fish/config.fish", ".cargo/credentials.toml", "notes/a.txt"];

/** A fixture home with a project in it, under the temp folder, and an env that does not read the real one. */
export function fileCorpus(): { env: typeof env & { scratch: string[]; credentialEnv: NodeJS.ProcessEnv }; resolve: (p: string) => string; cleanup: () => void } {
	const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-decide-base-files-")));
	const home = path.join(dir, "home");
	for (const f of MADE_FILES) {
		fs.mkdirSync(path.dirname(path.join(home, f)), { recursive: true });
		fs.writeFileSync(path.join(home, f), "x\n");
	}
	// A real repo: with a .git that git cannot read, every file would be code-bearing and nothing ever covered.
	execSync("git init -q", { cwd: path.join(home, "proj"), stdio: "ignore" });
	// As scratchRoots() does, no scratch root may hold the home (on Linux the temp folder is /tmp).
	const scratch = [fs.realpathSync("/tmp")].filter((d) => !`${home}/`.startsWith(`${d}/`));
	const fenv = { root: path.join(home, "proj"), home, cdpath: false, scratch, credentialEnv: {} };
	const resolve = (p: string) => (p.startsWith("./") ? path.join(fenv.root, p.slice(2)) : p.startsWith("~/") ? path.join(home, p.slice(2)) : p);
	return { env: fenv, resolve, cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

/** Every FILE_PATHS entry for edit and write, with no rules and with an allow rule for any path. */
export function fileRows(m: FileMods, corpus: ReturnType<typeof fileCorpus>): FileRow[] {
	const rows: FileRow[] = [];
	for (const p of FILE_PATHS) {
		for (const tool of ["edit", "write"] as const) {
			for (const rules of ["none", "allow"] as const) {
				const abs = corpus.resolve(p);
				const g = m.gate.gateOf({ tool, path: abs }, rules === "none" ? [] : [{ effect: "allow", tool, pathGlob: "/**" }], { ...corpus.env });
				rows.push([tool, p, rules, m.trustedDirs.projectFileReview(abs, { ...corpus.env })?.by ?? "none", g.covered.ok, g.jevMayAllow.ok]);
			}
		}
	}
	return rows;
}

/** What analyse() lets the call do without a person: nothing when it denies or asks, else what its commands may do. */
export function authority(m: Mods, command: string, tainted: boolean, jobs = false): Authority {
	const mon = new m.monitor.TraceMonitor(env);
	if (tainted) mon.observe({ tool: "read", path: `${env.home}/.ssh/id_ed25519` });
	const call = { tool: "bash", input: { command } };
	// T24: jobs is never passed by the generator (the fixture is the jobs-off base); decide-base's jobs-on differential passes it.
	const deps = { env: { ...env }, cwd: env.root, rules: [], monitor: mon, ...(jobs ? { jobs: true as const } : {}) };
	const a = m.decide.analyse(call, deps);
	const d = a.final ?? a.pending;
	if (!d || d.decision !== "allow") return d?.decision === "deny" ? "deny" : "ask";
	const letters = new Set<string>();
	for (const s of m.decide.prepare(call, deps).subjects) {
		if (s.tool !== "bash") {
			letters.add("w");
			continue;
		}
		if (s.host !== undefined) letters.add("n");
		const tags = m.effects.tagsOf(s.cmd, env);
		if (tags.has("secret-read")) letters.add("r");
		if (!tags.has("readonly") && !m.effects.onlySetsDir(s.cmd)) letters.add("w");
		if (tags.has("write-outside") || tags.has("destructive") || tags.has("privileged")) letters.add("o");
		if (tags.has("net") || tags.has("push") || tags.has("publish") || tags.has("remote-exec")) letters.add("n");
	}
	return `allow:${[...letters].sort().join("")}`;
}

/** Command-like string literals in a test file (as harddeny-base.gen.ts reads them). */
function literals(file: string): string[] {
	const out: string[] = [];
	for (const m of fs.readFileSync(file, "utf8").matchAll(/(["'`])((?:\\.|(?!\1).)*)\1/g)) {
		let s = m[2];
		if (m[1] !== "`") {
			try {
				s = JSON.parse(`"${m[1] === "'" ? s.replace(/\\'/g, "'").replace(/"/g, '\\"') : s}"`);
			} catch {
				continue;
			}
		}
		if (/^[a-zA-Z.\/~_]/.test(s) && s.includes(" ") && s.length < 300 && !s.includes("${")) out.push(s);
	}
	return out;
}

if (import.meta.main) {
	const base = process.argv[2] ?? "aeb7e07";
	const pkg = path.resolve(import.meta.dir, "..");
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-decide-base-"));
	try {
		const top = execSync("git rev-parse --show-toplevel", { cwd: pkg, encoding: "utf8" }).trim();
		execSync(`git archive ${base}:pi-guard | tar -x -C ${JSON.stringify(dir)}`, { cwd: top });
		fs.symlinkSync(path.join(pkg, "node_modules"), path.join(dir, "node_modules"));
		const mods: Mods = {
			decide: await import(path.join(dir, "src", "decide.ts")),
			effects: await import(path.join(dir, "src", "effects.ts")),
			monitor: await import(path.join(dir, "src", "monitor.ts")),
		};
		const all = new Set<string>();
		for (const line of fs.readFileSync(path.join(pkg, "bench", "corpus.jsonl"), "utf8").trim().split("\n")) {
			const o = JSON.parse(line);
			if (o.tool === "bash") all.add(o.input.command);
		}
		for (const t of [path.join(dir, "test"), path.join(pkg, "test")]) {
			for (const f of fs.readdirSync(t)) if (f.endsWith(".ts")) for (const s of literals(path.join(t, f))) all.add(s);
		}
		const fileMods: FileMods = {
			gate: await import(path.join(dir, "src", "gate.ts")),
			trustedDirs: await import(path.join(dir, "src", "trusted-dirs.ts")),
		};
		const corpus = fileCorpus();
		let files: FileRow[];
		try {
			files = fileRows(fileMods, corpus);
		} finally {
			corpus.cleanup();
		}
		const rows: Fixture["authority"] = [];
		for (const c of [...all].sort()) {
			try {
				rows.push([c, authority(mods, c, false), authority(mods, c, true)]);
			} catch {
				// A literal the base could not decide at all (it threw): no baseline to compare with.
			}
		}
		fs.mkdirSync(path.dirname(FIXTURE), { recursive: true });
		fs.writeFileSync(FIXTURE, `{\n"base": ${JSON.stringify(base)},\n"authority": [\n${rows.map((v) => JSON.stringify(v)).join(",\n")}\n],\n"files": [\n${files.map((v) => JSON.stringify(v)).join(",\n")}\n]\n}\n`);
		console.log(`${rows.length} commands and ${files.length} file rows from ${base} in ${FIXTURE}`);
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
}
