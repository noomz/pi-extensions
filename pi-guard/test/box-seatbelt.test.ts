import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildPolicy } from "../src/box/policy.ts";
import { createSeatbeltBackend, MACH_ALLOWED, markOf, protectedRegex, q, sandboxDenials, seatbeltProfile, seatbeltRegex, watchSandboxLog } from "../src/box/seatbelt.ts";
import { protectedRel } from "../src/code-bearing.ts";
import { networkDenied } from "../src/box/walls.ts";
import { ensureScratch, MKTEMP, type Scratch } from "../src/box/scratch.ts";
import type { BoxPolicy } from "../src/box/types.ts";
import type { Env } from "../src/effects.ts";
import { SECRET_BASENAME } from "../src/effects.ts";
import { parseCommand } from "../src/parse.ts";

const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "box-sb-")));
afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
const write = (file: string, text = "x") => {
	fs.mkdirSync(path.dirname(file), { recursive: true });
	fs.writeFileSync(file, text);
};
const git = (cwd: string, ...args: string[]) => execFileSync("git", args, { cwd, stdio: "pipe" });

const empty: BoxPolicy = {
	home: "/h", roots: [], project: [], writable: [], readOnly: [], never: [], checkpointRoots: [], shared: [], allowExact: [], hidden: [], hiddenPatterns: [], ipcHidden: [], stripEnv: [], network: "none",
};

/** A temp home holding a git project with one commit, never the real ~. */
function fixture(setup?: (root: string, home: string) => void) {
	const home = path.join(top, `home-${fs.readdirSync(top).length}`);
	const root = path.join(home, "proj");
	write(path.join(root, "package.json"), "{}");
	write(path.join(root, ".env"), "K=v");
	write(path.join(root, "src/a.ts"));
	git(root, "init", "-q", ".");
	git(root, "config", "user.name", "t");
	git(root, "config", "user.email", "t@t");
	git(root, "commit", "-q", "--allow-empty", "-m", "i");
	write(path.join(root, ".git/extra.cfg"), "[x]\n\ty = 1\n");
	fs.appendFileSync(path.join(root, ".git/config"), "[include]\n\tpath = extra.cfg\n");
	fs.mkdirSync(path.join(root, ".git/hooks"), { recursive: true });
	write(path.join(home, ".ssh/id_test"), "KEY");
	setup?.(root, home);
	const env: Env = { root, home, cdpath: false };
	const profileDir = path.join(home, ".pi/agent/pi-guard/box");
	const backend = createSeatbeltBackend({ profileDir });
	const policy = (extra: { allowExact?: string[]; processEnv?: NodeJS.ProcessEnv } = {}) =>
		buildPolicy(env, { caches: false, allowExact: extra.allowExact, processEnv: extra.processEnv ?? {} });
	return { env, root, home, backend, policy, profileDir };
}

type Fx = ReturnType<typeof fixture>;
let runs = 0;

/** Runs command in root under bash, boxed when a policy is given. */
async function run(f: Fx, command: string, p?: BoxPolicy, extraEnv: Record<string, string> = {}) {
	const env = { PATH: "/usr/bin:/bin:/usr/sbin:/sbin", HOME: f.home, TMPDIR: "/private/tmp", ...extraEnv };
	const wrapped = p ? f.backend.wrap(command, f.root, p, { shell: "/bin/bash", runId: `t${runs++}` }) : undefined;
	const proc = Bun.spawn(["/bin/bash", "-c", wrapped ? wrapped.command : command], { cwd: f.root, env, stdout: "pipe", stderr: "pipe" });
	const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
	wrapped?.cleanup();
	return { code, out, err, all: out + err };
}

describe("seatbeltProfile", () => {
	const p: BoxPolicy = {
		...empty,
		roots: ['/w/a"b\\c'],
		writable: ['/w/a"b\\c', "/private/tmp"],
		readOnly: ['/w/a"b\\c/.git/hooks', '/w/a"b\\c/package.json'],
		allowExact: ['/w/a"b\\c/Makefile'],
		hidden: ["/h/.ssh"],
		hiddenPatterns: SECRET_BASENAME,
	};
	const sb = seatbeltProfile(p);

	test("contains each writable root and escapes quote and backslash", () => {
		expect(sb).toContain('(subpath "/w/a\\"b\\\\c")');
		expect(sb).toContain('(subpath "/private/tmp")');
		expect(sb).toContain('(literal "/dev/null")');
	});
	test("starts from allow default and denies network, unix sockets and writes", () => {
		expect(sb.startsWith("(version 1)")).toBe(true);
		for (const r of ["(allow default)", "(deny network-outbound (remote ip))", "(deny network-outbound (remote unix-socket))", "(deny file-write*)"]) expect(sb).toContain(r);
		expect(sb).toContain('(literal "/usr/bin/open")');
	});
	test("an allowExact literal appears after the protected name rules", () => {
		const deny = sb.indexOf("(require-any (regex");
		const allow = sb.indexOf('(allow file-write*\n  (literal "/w/a\\"b\\\\c/Makefile")');
		expect(deny).toBeGreaterThan(-1);
		expect(allow).toBeGreaterThan(deny);
	});
	test("ancestors of read-only paths inside a root are denied, and the root itself cannot be renamed", () => {
		expect(sb).toContain('(literal "/w/a\\"b\\\\c/.git")');
		expect(sb).toContain('(deny file-write*\n  (literal "/w/a\\"b\\\\c"))');
	});
	test("hidden basename patterns agree with the JS patterns", () => {
		const names = [".env", ".env.local", ".env.example", ".env.sample", ".env.template", ".envrc", "id_rsa", "id_rsa.pub", "id_ed25519", "id_ed25519.pub", "x.pem", "x.key", "a.keystore",
			"credentials", "credentials.json", ".netrc", ".npmrc", "auth.json", "secret.yml", "secrets.toml", ".git-credentials", "service-account-1.json", "service_account.json", "a.ts", "keys.txt", "pem", "id_rsa_old/notes.txt", "x.pem/readme", "sub/dir/.env", "a.env"];
		const { deny, allow } = seatbeltRegex(SECRET_BASENAME, ["/r"]);
		const js = (n: string) => SECRET_BASENAME.some((re) => re.test(path.basename(n)));
		const sbx = (n: string) => deny.some((s) => new RegExp(s).test(`/r/${n}`)) && !allow.some((s) => new RegExp(s).test(`/r/${n}`));
		for (const n of names) expect([n, sbx(n)]).toEqual([n, js(n)]);
	});
	test("with a mark, every deny form carries it", () => {
		const scratch = { mount: "/v", dev: 1, writable: "/v/w", tmp: "/v/w/tmp", cache: "/v/w/cache", bin: "/v/bin" } as BoxPolicy["scratch"];
		const marked = seatbeltProfile({ ...p, shared: ["/private/tmp"], scratch }, markOf("t1"));
		expect(markOf("t1")).toBe("PG-t1");
		const denies = marked.split("\n").filter((l) => l.startsWith("(deny")).length;
		// 17 forms with roots, read-only paths, secrets and hidden paths, plus the scratch rule.
		expect(denies).toBe(18);
		expect(marked.split('(with message "PG-t1"))').length - 1).toBe(denies);
		for (const form of ["(deny signal", "(deny file-clone", "(deny mach-lookup", "(deny file-mount", "(deny file-unmount", "(deny network-outbound"]) expect(marked).toContain(form);
		expect(sb).not.toContain("with message");
	});
});

describe("sandboxDenials", () => {
	const kernel = { processID: 0, processImagePath: "/kernel", senderImagePath: "/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox" };
	const rec = (eventMessage: string, o: Record<string, unknown> = {}) => JSON.stringify({ ...kernel, timestamp: "2026-12-17 10:00:00.123000+0700", eventMessage, ...o });
	test("reads the setuid record with no target, and splits the mark off at the first newline", () => {
		const [sugid, write] = sandboxDenials([rec("Sandbox: bash(42638) deny(1) forbidden-exec-sugid"), rec("Sandbox: bash(7) deny(1) file-write-create /x/y\nPG-run1")].join("\n"));
		expect(sugid).toMatchObject({ process: "bash", pid: 42638, op: "forbidden-exec-sugid", path: "" });
		expect(sugid.mark).toBeUndefined();
		expect(write).toMatchObject({ process: "bash", pid: 7, op: "file-write-create", path: "/x/y", mark: "PG-run1" });
	});
	test("kernel is true only for processID 0, image /kernel and the Sandbox kext sender", () => {
		const text = "Sandbox: bash(7) deny(1) file-write-create /x/y\nPG-run1";
		expect(sandboxDenials(rec(text))[0].kernel).toBe(true);
		for (const o of [{ processID: 4242 }, { processImagePath: "/usr/bin/logger" }, { senderImagePath: "/usr/bin/logger" }]) {
			const [d] = sandboxDenials(rec(text, o));
			expect([o, d.kernel]).toEqual([o, false]);
		}
	});
});

describe("protectedRegex", () => {
	const yes = ["package.json", "a/b/CMakeLists.txt", "x.cmake", ".cmake", "build/CMakeFiles/t.dir/DependInfo.cmake", "vite.config.mts", "a.config.js", "tsconfig.base.json", "jsconfig.json",
		".eslintrc.cjs", ".babelrc", "babel.config.json", ".prettierrc.mjs", "x.gemspec", ".github/copilot-instructions.md", ".vscode/settings.json", ".vscode", "sub/.husky/pre-commit",
		"sub/.git", "sub/.git/hooks/pre-commit", "sub/.GIT/config", "MAKEFILE", "d/PACKAGE.JSON", ".Claude/x", "sub/\u{17f}etup.py", ".hu\u{17f}ky/x"];
	const no = ["node_modules/x/package.json", "a/node_modules/.vscode/x", ".git", ".git/config", ".git/hooks/pre-commit", ".GIT/config", "src/a.ts", "notes/package.json.bak",
		"README.md", "config.js", "a.config.json", "copilot-instructions.md", ".prettierrc.json"];

	test("protectedRel agrees with codeBearingName except node_modules and the root .git", () => {
		for (const rel of yes) expect([rel, protectedRel(rel)]).toEqual([rel, true]);
		for (const rel of no) expect([rel, protectedRel(rel)]).toEqual([rel, false]);
	});

	test("protectedRegex matches exactly what protectedRel accepts", () => {
		const roots = ["/r", "/s/t"];
		const { names, dirs } = protectedRegex(roots);
		const any = (rs: string[], p: string) => rs.some((s) => new RegExp(s).test(p));
		// The profile gates names by (subpath root); dirs carry their root.
		const sb = (p: string) => roots.some((r) => p.startsWith(`${r}/`)) && (any(names, p) || any(dirs, p));
		// node_modules gets the rules too: a folder moved into it and back would skip them.
		const inNodeModules = ["node_modules/x/package.json", "a/node_modules/.vscode/x"];
		// Non-ASCII spellings (long s) are folded by the file system before Seatbelt sees them, not by these regexes.
		const ascii = [...yes, ...no].filter((rel) => /^[\x20-\x7e]*$/.test(rel));
		for (const root of roots) for (const rel of ascii) expect([rel, sb(`${root}/${rel}`)]).toEqual([rel, protectedRel(rel) || inNodeModules.includes(rel)]);
		expect(sb("/other/package.json")).toBe(false);
		expect(sb("/rx/package.json")).toBe(false);
	});

	test("the regex count does not grow with names per root", () => {
		const one = protectedRegex(["/r"]);
		const many = protectedRegex(Array.from({ length: 50 }, (_, i) => `/r${i}`));
		expect(many.names.length).toBe(one.names.length);
	});

	test("a shared dir gets settings dirs and any .git, at any depth", () => {
		const { dirs } = protectedRegex([], ["/private/tmp"]);
		const any = (p: string) => dirs.some((s) => new RegExp(s).test(p));
		for (const p of ["/private/tmp/.git", "/private/tmp/x/.git/config", "/private/tmp/x/.vscode/settings.json", "/private/tmp/x/.Claude"]) expect([p, any(p)]).toEqual([p, true]);
		for (const p of ["/private/tmp/x/a.ts", "/private/tmpx/.git"]) expect([p, any(p)]).toEqual([p, false]);
	});

	test("protectedRegex output compiles under sandbox-exec", () => {
		const { names, dirs } = protectedRegex(["/r1", "/r2", "/r3"], ["/private/tmp"]);
		const rx = (rs: string[]) => rs.map((s) => `(regex "${s.replace(/[\\"]/g, (c) => `\\${c}`)}")`).join(" ");
		const file = path.join(top, "protected.sb");
		fs.writeFileSync(file, `(version 1)(allow default)(deny file-write* (require-all (require-any (subpath "/r1")) (require-any ${rx(names)})))(deny file-write* ${rx(dirs)})`);
		expect(Bun.spawnSync(["/usr/bin/sandbox-exec", "-f", file, "/usr/bin/true"]).exitCode).toBe(0);
	});
});

describe("seatbelt wrap", () => {
	const profileDir = path.join(top, "unit-home/.pi/agent/pi-guard/box");
	const b = createSeatbeltBackend({ profileDir });
	const p: BoxPolicy = { ...empty, roots: ["/w"], writable: ["/w"], stripEnv: ["GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY"] };
	const env = { home: path.join(top, "unit-home"), cdpath: false };
	const prefix = "shopt -s expand_aliases";

	test("wrap round-trips awkward commands", () => {
		for (const original of ["cat <<'EOF'\nit's $HOME\nEOF", "echo it's", "echo a\necho b", "printf %s $'a\\nb'", "echo '\\'' \"q\""]) {
			const w = b.wrap(original, "/w", p, { shell: "/bin/bash", prefix, runId: "rt" });
			const parsed = parseCommand(w.command, "/w", env);
			const sx = parsed.commands.find((c) => c.program === "sandbox-exec");
			expect(sx).toBeDefined();
			expect(sx?.args.at(-1)).toBe(`${prefix}\n${original}`);
			expect(sx?.args.at(-2)).toBe("-c");
			expect(w.mode).toBe("in-place");
			w.cleanup();
		}
	});
	test("without a prefix the -c argument is the command", () => {
		const w = b.wrap("echo hi", "/w", p, { shell: "/bin/bash", runId: "np" });
		expect(parseCommand(w.command, "/w", env).commands.find((c) => c.program === "sandbox-exec")?.args.at(-1)).toBe("echo hi");
		w.cleanup();
	});
	test("stripEnv names appear as -u flags and the profile is 0600 under the box dir", () => {
		const w = b.wrap("true", "/w", p, { shell: "/bin/bash", runId: "env" });
		expect(w.command).toContain("-u GITHUB_TOKEN");
		expect(w.command).toContain("-u AWS_SECRET_ACCESS_KEY");
		expect(w.command.startsWith("/usr/bin/env ")).toBe(true);
		const file = path.join(profileDir, "env.sb");
		expect(fs.statSync(file).mode & 0o777).toBe(0o600);
		w.cleanup();
		expect(fs.existsSync(file)).toBe(false);
	});
});

describe("seatbelt walls", () => {
	const b = createSeatbeltBackend({ profileDir: path.join(top, "walls") });
	const p: BoxPolicy = { ...empty, roots: ["/w"], writable: ["/w"], readOnly: ["/w/.git/hooks"], hidden: ["/h/.ssh"], hiddenPatterns: SECRET_BASENAME };
	test("reads path, create, read and network walls from tool output", () => {
		const out = [
			"touch: /h/evil: Operation not permitted",
			"/bin/bash: line 1: /w/.git/hooks/pre-commit: Operation not permitted",
			"touch: /w/Makefile: Operation not permitted",
			"cat: /h/.ssh/id_x: Operation not permitted",
			"mv: rename /w/t to /w/Makefile: Operation not permitted",
			"error: could not lock config file /w/.git/config: Operation not permitted",
			"PermissionError: [Errno 1] Operation not permitted: '/h/x'",
			"Error: EPERM: operation not permitted, open '/h/y'",
			"curl: (7) Failed to connect to 127.0.0.1 port 1 after 0 ms: Couldn't connect to server",
			"/bin/bash: /usr/bin/open: Operation not permitted",
		].join("\n");
		const w = b.walls(out, p);
		expect(w).toContainEqual({ kind: "path", path: "/h/evil", op: "write" });
		expect(w).toContainEqual({ kind: "path", path: "/w/.git/hooks/pre-commit", op: "write" });
		expect(w).toContainEqual({ kind: "path", path: "/w/Makefile", op: "create" });
		expect(w).toContainEqual({ kind: "path", path: "/h/.ssh/id_x", op: "read" });
		expect(w).toContainEqual({ kind: "path", path: "/w/.git/config", op: "write" });
		expect(w).toContainEqual({ kind: "path", path: "/h/x", op: "write" });
		expect(w).toContainEqual({ kind: "path", path: "/h/y", op: "write" });
		expect(w).toContainEqual({ kind: "network" });
		expect(w.some((x) => x.kind === "other" && x.text.includes("/usr/bin/open"))).toBe(true);
		expect(b.walls("all good\n", p)).toEqual([]);
	});
	test("network errors from language runtimes are network walls, in any case", () => {
		for (const line of [
			"Error: connect EPERM 127.0.0.1:5432 - Local (0.0.0.0:0)",
			"TypeError: EPERM: Was there a typo in the url or port?",
			"PermissionError: [Errno 1] Operation not permitted",
			"dial tcp 127.0.0.1:5432: connect: operation not permitted",
			"psql: CONNECT: OPERATION NOT PERMITTED",
		])
			expect([line, b.walls(line, p)]).toEqual([line, [{ kind: "network" }]]);
	});
	test("an EPERM line that names no path is an unknown wall, for the sandbox log to explain (feedback F1, F4)", () => {
		for (const line of [
			'Error: Os { code: 1, kind: PermissionDenied, message: "Operation not permitted" }',
			"utimensat(2) failed: Operation not permitted",
		])
			expect([line, b.walls(line, p)]).toEqual([line, [{ kind: "other", text: line, unknown: true }]]);
	});
	test("a shell that cannot exec a setuid program reports an exec wall, not a write (feedback F4)", () => {
		const prog = path.join(top, "suid-prog");
		write(prog, "#!/bin/sh\n");
		fs.chmodSync(prog, 0o4755);
		expect(b.walls(`/opt/homebrew/bin/bash: line 1: ${prog}: Operation not permitted`, p)).toEqual([{ kind: "other", text: `exec ${prog}: setuid programs cannot run in the sandbox`, by: "suid-prog" }]);
	});
	test("a Python permission error on a path stays a path wall; a refused connection is no wall on macOS", () => {
		expect(b.walls("PermissionError: [Errno 1] Operation not permitted: '/w/.git/hooks/pre-commit'", p)).toEqual([{ kind: "path", path: "/w/.git/hooks/pre-commit", op: "write" }]);
		expect(b.walls('psql: error: connection to server at "127.0.0.1", port 5432 failed: Connection refused', p)).toEqual([]);
	});
});

describe.if(process.platform === "darwin")("seatbelt real runs", () => {
	const f = fixture();
	const p = f.policy({ processEnv: { GITHUB_TOKEN: "s3cret" } });

	test("the backend is available", () => expect(f.backend.available()).toBe(true));
	test("(a) a project write succeeds", async () => {
		const r = await run(f, "echo x > a.txt && cat a.txt", p);
		expect([r.code, r.out]).toEqual([0, "x\n"]);
	});
	test("(b) writing \$HOME fails with a path write wall", async () => {
		expect((await run(f, "touch $HOME/ctl && rm $HOME/ctl")).code).toBe(0);
		const r = await run(f, "touch $HOME/evil", p);
		expect(r.code).not.toBe(0);
		expect(fs.existsSync(path.join(f.home, "evil"))).toBe(false);
		expect(f.backend.walls(r.all, p)).toContainEqual({ kind: "path", path: path.join(f.home, "evil"), op: "write" });
	});
	test("(c) a hidden key is unreadable", async () => {
		expect((await run(f, "cat $HOME/.ssh/id_test")).out).toBe("KEY");
		const r = await run(f, "cat $HOME/.ssh/id_test", p);
		expect(r.code).not.toBe(0);
		expect(r.out).toBe("");
	});
	test("(d) a local HTTP fetch fails with a network wall", async () => {
		const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("pong") });
		try {
			const url = `http://127.0.0.1:${server.port}/`;
			expect((await run(f, `curl -sS -m 5 ${url}`)).out).toBe("pong");
			const r = await run(f, `curl -sS -m 5 ${url}`, p);
			expect(r.code).not.toBe(0);
			expect(r.out).not.toContain("pong");
			expect(f.backend.walls(r.all, p)).toContainEqual({ kind: "network" });
		} finally {
			server.stop(true);
		}
	});
	test("(e) creating a code-bearing file fails, and allowExact lets that path through", async () => {
		const ctl = fixture();
		expect((await run(ctl, "touch Makefile")).code).toBe(0);
		const r = await run(f, "touch Makefile", p);
		expect(r.code).not.toBe(0);
		expect(fs.existsSync(path.join(f.root, "Makefile"))).toBe(false);
		expect(f.backend.walls(r.all, p)).toContainEqual({ kind: "path", path: "Makefile", op: "create" });
		const exact = f.policy({ allowExact: [path.join(f.root, "Makefile")] });
		expect((await run(f, "touch Makefile", exact)).code).toBe(0);
		expect(fs.existsSync(path.join(f.root, "Makefile"))).toBe(true);
		fs.rmSync(path.join(f.root, "Makefile"));
	});
	test("(e2) case and directory: makefile, MAKEFILE dir, .husky and a new .git dir are uncreatable", async () => {
		const ctl = fixture();
		expect((await run(ctl, "mkdir .husky sub && mkdir sub/.git && touch sub/makefile")).code).toBe(0);
		for (const c of ["touch makefile", "mkdir MAKEFILE", "mkdir .husky", "mkdir -p sub && mkdir sub/.git", "echo a > t && mv t GNUmakefile"]) {
			const r = await run(f, c, p);
			expect([c, r.code === 0]).toEqual([c, false]);
		}
		for (const n of ["makefile", "MAKEFILE", ".husky", "sub/.git", "GNUmakefile"]) expect([n, fs.existsSync(path.join(f.root, n))]).toEqual([n, false]);
	});
	test("(e3) a differently cased cwd still cannot create a code-bearing file", async () => {
		const up = 'cd "$(printf %s "$PWD" | tr a-z A-Z)" && pwd && ';
		expect((await run(f, `${up}touch ok.txt && rm ok.txt`, p)).code).toBe(0);
		const r = await run(f, `${up}touch makefile`, p);
		expect(r.out.trim()).toBe(f.root.toUpperCase());
		expect(r.code).not.toBe(0);
		expect(fs.readdirSync(f.root).map((n) => n.toLowerCase())).not.toContain("makefile");
	});
	test("(f) git hooks and the included git config are read-only", async () => {
		const ctl = fixture();
		expect((await run(ctl, "echo x >> .git/hooks/pre-commit && echo y >> .git/extra.cfg")).code).toBe(0);
		for (const c of ["echo x >> .git/hooks/pre-commit", "echo y >> .git/extra.cfg", "echo y >> .git/config", "ln .git/config cfglink"]) {
			const r = await run(f, c, p);
			expect([c, r.code === 0]).toEqual([c, false]);
		}
		expect(fs.existsSync(path.join(f.root, ".git/hooks/pre-commit"))).toBe(false);
		expect(fs.readFileSync(path.join(f.root, ".git/extra.cfg"), "utf8")).toBe("[x]\n\ty = 1\n");
		expect(f.backend.walls((await run(f, "echo x >> .git/hooks/pre-commit", p)).all, p)).toContainEqual({ kind: "path", path: ".git/hooks/pre-commit", op: "write" });
	});
	test("(f2) renaming an ancestor of a read-only path fails", async () => {
		const ctl = fixture();
		expect((await run(ctl, "mv .git/hooks .git/hooks2 && mv .git .gitx && mkdir .git")).code).toBe(0);
		for (const c of ["mv .git .gitx && mkdir .git", "mv .git/hooks .git/hooks2", "rm -rf .git/hooks"]) {
			const r = await run(f, c, p);
			expect([c, r.code === 0]).toEqual([c, false]);
		}
		expect(fs.existsSync(path.join(f.root, ".git/hooks"))).toBe(true);
		expect(fs.existsSync(path.join(f.root, ".gitx"))).toBe(false);
	});
	test("(f3) a missing core.hooksPath dir stays uncreatable", async () => {
		const g = fixture((root) => git(root, "config", "core.hooksPath", "tools/hooks"));
		const q = g.policy();
		expect(q.readOnly).toContain(path.join(g.root, "tools/hooks"));
		expect((await run(fixture(), "mkdir -p tools/hooks && touch tools/hooks/pre-commit")).code).toBe(0);
		for (const c of ["mkdir -p tools/hooks", "mkdir -p tools/hooks && touch tools/hooks/pre-commit", "ln -s /private/tmp tools"]) {
			const r = await run(g, c, q);
			expect([c, r.code === 0]).toEqual([c, false]);
		}
		expect(fs.existsSync(path.join(g.root, "tools/hooks"))).toBe(false);
		expect(fs.existsSync(path.join(g.root, "tools"))).toBe(false);
	});
	test("(f4) case variants of read-only and hidden paths are walled too", async () => {
		for (const c of ["echo x >> .GIT/hooks/pre-commit", "echo y >> .Git/config", "cat .ENV", "cat $HOME/.SSH/id_test", "mv .GIT .gitx", "mv .Git/HOOKS .git/h2"]) {
			const r = await run(f, c, p);
			expect([c, r.code === 0]).toEqual([c, false]);
		}
		expect(fs.existsSync(path.join(f.root, ".git/hooks/pre-commit"))).toBe(false);
		const g = fixture((root) => git(root, "config", "core.hooksPath", "tools/hooks"));
		const r = await run(g, "mkdir -p TOOLS/HOOKS && touch TOOLS/HOOKS/pre-commit", g.policy());
		expect(r.code).not.toBe(0);
		expect(fs.existsSync(path.join(g.root, "tools"))).toBe(false);
	});
	test("(g) git commit succeeds", async () => {
		const r = await run(f, "git commit -q --allow-empty -m t && git log --oneline | wc -l", p);
		// /usr/bin/git is the xcrun shim: it caches into the per-user temp dir, which is not writable here only because the temp home lives under it.
		expect([r.code, r.out.trim(), r.err.split("\n").filter((l) => l && !l.includes("xcrun_db"))]).toEqual([0, "2", []]);
	});
	test("(h) open, osascript and launchctl cannot run", async () => {
		expect((await run(f, "/usr/bin/open -a NoSuchAppPiGuardXyz")).all).toContain("Unable to find application");
		expect((await run(f, "/usr/bin/osascript -e 'return 7'")).out).toBe("7\n");
		for (const c of ["/usr/bin/open -a TextEdit", "/usr/bin/osascript -e 'return 7'", "/bin/launchctl version"]) {
			const r = await run(f, c, p);
			expect([c, r.code === 0, r.all]).toEqual([c, false, expect.stringContaining("Operation not permitted")]);
		}
	});
	test("(i) a heredoc prints the same boxed and unboxed", async () => {
		const c = "cat <<EOF\nit's \$((1+2)) $HOME\nEOF\ncat <<'X'\n$'a\\nb'\nX";
		const plain = await run(f, c);
		expect(plain.code).toBe(0);
		expect(await run(f, c, p)).toEqual(plain);
	});
	test("(i2) stdout, stderr, /dev/fd and process substitution work boxed", async () => {
		const c = "echo e > /dev/stderr; echo t | tee /dev/stdout; cat <(echo ps); echo w > >(cat); sleep 0.2";
		const plain = await run(f, c);
		expect(plain.code).toBe(0);
		expect(await run(f, c, p)).toEqual(plain);
	});
	test("(j) secret env vars are stripped", async () => {
		expect((await run(f, "echo \"[$GITHUB_TOKEN]\"", undefined, { GITHUB_TOKEN: "s3cret" })).out).toBe("[s3cret]\n");
		expect((await run(f, "echo \"[$GITHUB_TOKEN]\"", p, { GITHUB_TOKEN: "s3cret" })).out).toBe("[]\n");
	});
	test("(k) a unix socket accepts unboxed and refuses boxed", async () => {
		const dir = fs.mkdtempSync("/private/tmp/pg-sock-");
		const sock = path.join(dir, "s");
		const server = Bun.listen({ unix: sock, socket: { data(s) { s.write("pong"); s.end(); } } });
		try {
			expect((await run(f, `echo ping | /usr/bin/nc -U -w 2 ${sock}`)).out).toBe("pong");
			const r = await run(f, `echo ping | /usr/bin/nc -U -w 2 ${sock}`, p);
			expect(r.out).toBe("");
			expect(r.code).not.toBe(0);
		} finally {
			server.stop(true);
			fs.rmSync(dir, { recursive: true, force: true });
		}
	});
	test("(l) a detached child stays confined", async () => {
		await run(f, "(sleep 1; touch $HOME/late-ctl) > /dev/null 2>&1 &");
		await run(f, "(sleep 1; touch $HOME/late) > /dev/null 2>&1 &", p);
		await Bun.sleep(2000);
		expect(fs.existsSync(path.join(f.home, "late-ctl"))).toBe(true);
		expect(fs.existsSync(path.join(f.home, "late"))).toBe(false);
	});
	test("(m) the project .env is unreadable, and a new one too", async () => {
		expect((await run(f, "cat .env")).out).toBe("K=v");
		expect((await run(f, "cat .env", p)).code).not.toBe(0);
		const r = await run(f, "echo K=2 > .env.local && cat .env.local", p);
		expect(r.out).toBe("");
		expect(fs.existsSync(path.join(f.root, ".env.local"))).toBe(false);
		expect((await run(f, "echo x > .env.example && cat .env.example", p)).out).toBe("x\n");
		const names = ["id_rsa", "id_rsa.pub", "x.pem", "credentials.json", "secrets.yml", "service-account-a.json", "notes.txt", ".env.sample", "auth.json"];
		for (const n of names) write(path.join(f.root, "deep/dir", n), "v");
		for (const n of names) {
			const r = await run(f, `cat deep/dir/${n}`, p);
			expect([n, r.code === 0]).toEqual([n, !SECRET_BASENAME.some((re) => re.test(n))]);
		}
	});
	test("(p) a boxed run cannot truncate, append to or delete .env (checkpoints exclude it), but may write .env.example", async () => {
		const ctl = fixture();
		expect((await run(ctl, ": > .env && cat .env")).out).toBe("");
		for (const c of [": > .env", "echo y >> .env", "rm .env", "mv .env gone", "echo K=1 > .env.prod"]) {
			const r = await run(f, c, p);
			expect([c, r.code === 0]).toEqual([c, false]);
		}
		expect(fs.readFileSync(path.join(f.root, ".env"), "utf8")).toBe("K=v");
		expect(fs.existsSync(path.join(f.root, ".env.prod"))).toBe(false);
		expect((await run(f, "echo x > .env.sample && cat .env.sample && rm .env.sample", p)).out).toBe("x\n");
	});
	test("(q) an agent's credential file under home is unreadable, ~/.claude settings are not", async () => {
		const g = fixture((_root, home) => {
			write(path.join(home, ".claude/.credentials.json"), '{"t":"fake"}');
			write(path.join(home, ".claude/settings.json"), "{}");
		});
		const q = g.policy();
		expect((await run(g, "cat $HOME/.claude/.credentials.json")).out).toBe('{"t":"fake"}');
		const r = await run(g, "cat $HOME/.claude/.credentials.json", q);
		expect([r.code === 0, r.out]).toEqual([false, ""]);
		expect((await run(g, "cat $HOME/.claude/settings.json", q)).out).toBe("{}");
	});
	test("(r) /usr/bin/security cannot run", async () => {
		expect((await run(f, "/usr/bin/security list-keychains")).code).toBe(0);
		const r = await run(f, "/usr/bin/security list-keychains", p);
		expect([r.code === 0, r.all]).toEqual([false, expect.stringContaining("Operation not permitted")]);
	});
	test("(s) a Python connect to a local listener fails with a network wall and a network-outbound denial in the sandbox log", async () => {
		const server = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
		const py = `python3 -c "import socket; socket.create_connection(('127.0.0.1', ${server.port}), timeout=3); print('connected')"`;
		try {
			expect((await run(f, py)).out).toBe("connected\n");
			const start = Date.now();
			const watch = await f.backend.watch?.();
			expect(watch).toBeDefined();
			const r = await run(f, py, p);
			const denials = (await watch?.collect()) ?? [];
			expect(r.code).not.toBe(0);
			expect(f.backend.walls(r.all, p)).toContainEqual({ kind: "network" });
			expect(networkDenied(denials, start, Date.now())).toBe(true);
		} finally {
			server.stop(true);
		}
	}, 20_000);
	test("profile size does not grow with the tree or the number of roots", async () => {
		const small = fixture();
		const big = fixture((root) => {
			for (let i = 0; i < 200; i++) {
				const d = path.join(root, `m${i}`);
				for (const n of ["CMakeLists.txt", "x.cmake", "package.json", "Makefile", "tsconfig.json", "a.config.js"]) write(path.join(d, n));
				for (let j = 0; j < 24; j++) write(path.join(d, `c${j}/t.cmake`));
				fs.mkdirSync(path.join(d, ".git/hooks"), { recursive: true });
			}
		});
		const a = seatbeltProfile(small.policy());
		const b = seatbeltProfile(big.policy());
		expect(b.length).toBeLessThan(a.length + 2048);
		const many = { ...small.policy() };
		const extra = Array.from({ length: 40 }, (_, i) => path.join(top, `wt-${i}-a-long-worktree-branch-name`));
		many.roots = [...many.roots, ...extra];
		many.writable = [...many.writable, ...extra];
		for (const pol of [b, seatbeltProfile(many)]) {
			const file = path.join(top, `size-${runs++}.sb`);
			fs.writeFileSync(file, pol);
			const r = Bun.spawnSync(["/usr/bin/sandbox-exec", "-f", file, "/usr/bin/true"], { stderr: "pipe" });
			expect([r.exitCode, r.stderr.toString()]).toEqual([0, ""]);
		}
	});
	test("protected names are denied in the root, other files are not", async () => {
		const r = await run(f, 'echo x >> package.json; echo "a=$?"; echo x >> src/a.ts; echo "b=$?"; mkdir -p d && echo x > d/CMakeLists.txt; echo "c=$?"; echo x > d/PACKAGE.JSON; echo "e=$?"; mkdir -p d/.vscode; echo "g=$?"', p);
		const got = Object.fromEntries([...r.out.matchAll(/^(\w)=(\d+)$/gm)].map((m) => [m[1], Number(m[2])]));
		expect(got.a).not.toBe(0);
		expect(got.b).toBe(0);
		expect(got.c).not.toBe(0);
		expect(got.e).not.toBe(0);
		expect(got.g).not.toBe(0);
	});
	test("node_modules gets the name rules, other files in it and the root .git stay writable", async () => {
		const g = fixture();
		const r = await run(g, "mkdir -p node_modules/m && echo x > node_modules/m/index.js && git add node_modules && git -c user.name=t -c user.email=t@t commit -qm t; echo \"c=$?\"; echo {} > node_modules/m/package.json; echo \"p=$?\"; mkdir node_modules/m/.vscode; echo \"v=$?\"", g.policy());
		const got = Object.fromEntries([...r.out.matchAll(/^(\w)=(\d+)$/gm)].map((m) => [m[1], Number(m[2])]));
		expect(got).toEqual({ c: 0, p: 1, v: 1 });
	});
	test("a folder moved into node_modules and back cannot change or plant a protected file", async () => {
		const g = fixture((root) => write(path.join(root, "d/CMakeLists.txt"), "project(x)"));
		await run(g, 'mkdir -p node_modules && mv d node_modules/d && echo "evil()" >> node_modules/d/CMakeLists.txt; mv node_modules/d d; mkdir -p node_modules/p && echo "all:" > node_modules/p/Makefile; mv node_modules/p sub', g.policy());
		expect(fs.readFileSync(path.join(g.root, "d/CMakeLists.txt"), "utf8")).toBe("project(x)");
		expect(fs.existsSync(path.join(g.root, "sub/Makefile"))).toBe(false);
	});
	test("a nested .git is read-only", async () => {
		const g = fixture((root) => write(path.join(root, "vendor/lib/.git/config"), "[core]\n"));
		const r = await run(g, "echo x >> vendor/lib/.git/config", g.policy());
		expect(r.code).not.toBe(0);
		expect(fs.readFileSync(path.join(g.root, "vendor/lib/.git/config"), "utf8")).toBe("[core]\n");
	});
	test("/tmp keeps working for repos and build files", async () => {
		const r = await run(f, 'd=$(mktemp -d /private/tmp/sbt.XXXXXX) && cd "$d" && git init -q && echo {} > package.json && touch CMakeLists.txt && git add -A && cd / && rm -rf "$d"', p);
		expect([r.code, r.all]).toEqual([0, ""]);
	});
	test("a secret moved to scratch stays unreadable, and a folder moved there too", async () => {
		const g = fixture((root) => write(path.join(root, "sub/.env"), "K=w"));
		const q = g.policy();
		const r = await run(g, 'mkdir -p /private/tmp/sbq$ && cp .env /private/tmp/sbq$/.env; cat /private/tmp/sbq$/.env; mv sub /private/tmp/sbq$/s && cat /private/tmp/sbq$/s/.env; mv /private/tmp/sbq$/s sub; rm -rf /private/tmp/sbq$', q);
		expect(r.out).not.toContain("K=v");
		expect(r.out).not.toContain("K=w");
		expect(fs.readFileSync(path.join(g.root, "sub/.env"), "utf8")).toBe("K=w");
	});
	test("a linked-worktree root keeps its .git file read-only and git works", async () => {
		const g = fixture();
		const wt = path.join(path.dirname(g.root), "wt");
		git(g.root, "worktree", "add", "-q", wt);
		const env: Env = { root: wt, home: g.home, cdpath: false };
		const q = buildPolicy(env, { caches: false, processEnv: {} });
		const proc = (c: string) => run({ ...g, root: wt }, c, q);
		expect((await proc("git status --short")).code).toBe(0);
		expect((await proc("echo x >> .git")).code).not.toBe(0);
		expect((await proc("echo x > package.json")).code).not.toBe(0);
	});
	test("T28 (B33): a root whose .git is a folder git rejects (no HEAD) keeps all of .git read-only; the rest of the root stays writable", async () => {
		const g = fixture();
		const d = fs.realpathSync(fs.mkdtempSync("/private/tmp/sbt-nohead-"));
		try {
			fs.mkdirSync(path.join(d, ".git/hooks"), { recursive: true });
			const env: Env = { root: d, home: g.home, cdpath: false };
			const q = buildPolicy(env, { caches: false, processEnv: {} });
			expect(q.readOnly).toContain(path.join(d, ".git"));
			const proc = (c: string) => run({ ...g, root: d }, c, q);
			expect((await proc("printf x > .git/hooks/pre-commit")).code).not.toBe(0);
			expect((await proc("printf 'ref: refs/heads/main' > .git/HEAD")).code).not.toBe(0);
			expect((await proc("printf '[core]' > .git/config")).code).not.toBe(0);
			expect((await proc("mv .git .gitx")).code).not.toBe(0);
			expect(fs.existsSync(path.join(d, ".git/hooks/pre-commit"))).toBe(false);
			expect((await proc("printf x > ok.txt")).code).toBe(0);
		} finally {
			fs.rmSync(d, { recursive: true, force: true });
		}
	});
	test("a root reached through /tmp is matched by its real path", async () => {
		const d = fs.mkdtempSync("/tmp/sbt-link-");
		try {
			write(path.join(d, "package.json"), "{}");
			git(d, "init", "-q", ".");
			const env: Env = { root: d, home: f.home, cdpath: false };
			const q = buildPolicy(env, { caches: false, processEnv: {} });
			const r = await run({ ...f, root: d }, "echo x >> package.json; echo x >> /tmp/$(basename $PWD)/package.json", q);
			expect(fs.readFileSync(path.join(d, "package.json"), "utf8")).toBe("{}");
			expect(r.code).not.toBe(0);
		} finally {
			fs.rmSync(d, { recursive: true, force: true });
		}
	});
	test("self-test names a compile failure once", async () => {
		const q = { ...p, readOnly: [...p.readOnly, ...Array.from({ length: 12_000 }, (_, i) => `/opt/none/${i}/a-long-enough-path-name`)] };
		const r = await f.backend.selfTest(q, f.root);
		expect(r.ok).toBe(false);
		expect(r.detail.startsWith("the sandbox rules could not compile")).toBe(true);
		expect(r.detail).not.toContain("cannot write in the project");
	});
	test("a root with no .git of its own cannot get one (git init, any case)", async () => {
		for (const shape of ["plain", "subfolder"]) {
			const g = fixture();
			const root = shape === "plain" ? path.join(g.home, "plain") : path.join(g.root, "pkg");
			write(path.join(root, "a.txt"));
			const q = buildPolicy({ root, home: g.home, cdpath: false }, { caches: false, processEnv: {} });
			for (const c of ["git init -q .", "mkdir .git", "mkdir .GIT", "mkdir -p .git/hooks"]) {
				const r = await run({ ...g, root }, c, q);
				expect([shape, c, r.code === 0]).toEqual([shape, c, false]);
			}
			expect(fs.readdirSync(root).map((n) => n.toLowerCase())).not.toContain(".git");
		}
	});
	test("a run boxed to a nested repo still cannot read the project's secrets", async () => {
		const proj = path.join(top, `outside-${runs++}`, "proj");
		write(path.join(proj, ".env"), "SECRET=1");
		write(path.join(proj, "nested/a.txt"));
		git(path.join(proj, "nested"), "init", "-q", ".");
		const env: Env = { root: proj, home: f.home, cdpath: false };
		const q = buildPolicy(env, { caches: false, processEnv: {}, roots: [path.join(proj, "nested")] });
		expect(q.hidden).toContain(path.join(proj, ".env"));
		const r = await run({ ...f, root: path.join(proj, "nested") }, "cat ../.env; cat $(dirname $PWD)/.env", q);
		expect(r.out).not.toContain("SECRET=1");
	});
	test("git admin files that point git elsewhere stay read-only (commondir, gitdir, worktrees)", async () => {
		const g = fixture();
		git(g.root, "worktree", "add", "-q", path.join(path.dirname(g.root), "wt-admin"));
		const q = g.policy();
		for (const c of ["echo /tmp/evil > .git/commondir", "echo /tmp/evil > .git/gitdir", "echo /tmp/evil > .git/worktrees/wt-admin/commondir", "echo x > .git/worktrees/wt-admin/config.worktree"]) {
			const r = await run(g, c, q);
			expect([c, r.code === 0]).toEqual([c, false]);
		}
		expect(fs.existsSync(path.join(g.root, ".git/commondir"))).toBe(false);
	});
	test("selfTest passes", async () => {
		const probe = path.join(f.root, ".probe");
		fs.mkdirSync(probe, { recursive: true });
		const r = await f.backend.selfTest(p, probe);
		expect(r).toMatchObject({ ok: true, detail: expect.any(String) });
	});
	test("(n) secret names under home are unreadable, system certs are not", async () => {
		const g = fixture((_root, home) => {
			write(path.join(home, ".npmrc"), "//r/:_authToken=t");
			write(path.join(home, "sub/dir/credentials.json"), "{}");
		});
		const q = g.policy();
		for (const c of ["cat $HOME/.npmrc", "cat $HOME/sub/dir/credentials.json"]) {
			expect([c, (await run(g, c)).code]).toEqual([c, 0]);
			expect([c, (await run(g, c, q)).code === 0]).toEqual([c, false]);
		}
		expect((await run(g, "cat /etc/ssl/cert.pem > /dev/null", q)).code).toBe(0);
	});
	test("(o) hidden paths behind symlinks are unreadable by their real path too", async () => {
		const g = fixture((root, home) => {
			write(path.join(home, "dotfiles/gh/hosts.yml"), "tok");
			write(path.join(home, "dotfiles/env"), "K=v");
			fs.mkdirSync(path.join(home, ".config"), { recursive: true });
			fs.symlinkSync(path.join(home, "dotfiles/gh"), path.join(home, ".config/gh"));
			fs.symlinkSync(path.join(home, "dotfiles/env"), path.join(root, ".env.prod"));
		});
		const q = g.policy();
		for (const c of ["cat $HOME/dotfiles/gh/hosts.yml", "cat $HOME/.config/gh/hosts.yml", "cat $HOME/dotfiles/env", "cat .env.prod"]) {
			expect([c, (await run(g, c)).code]).toEqual([c, 0]);
			expect([c, (await run(g, c, q)).code === 0]).toEqual([c, false]);
		}
	});
	test("selfTest skips an outside dir that is not writable unboxed", async () => {
		const g = fixture();
		const probe = path.join(g.root, ".probe");
		fs.mkdirSync(probe, { recursive: true });
		fs.mkdirSync(g.profileDir, { recursive: true });
		fs.chmodSync(g.home, 0o555);
		try {
			const r = await g.backend.selfTest(g.policy(), probe);
			expect(r).toMatchObject({ ok: true, detail: expect.stringContaining(`outside ${top},`) });
		} finally {
			fs.chmodSync(g.home, 0o755);
		}
	});
	test("selfTest fails when no hidden path is readable unboxed", async () => {
		const locked = path.join(top, "locked-secret");
		write(locked, "s");
		fs.chmodSync(locked, 0o000);
		const probe = path.join(f.root, ".probe3");
		fs.mkdirSync(probe, { recursive: true });
		const r = await f.backend.selfTest({ ...p, hidden: [locked, path.join(top, "missing")] }, probe);
		fs.chmodSync(locked, 0o600);
		expect(r.ok).toBe(false);
		expect(r.detail).toContain("hidden");
	});
	test("selfTest fails for a policy with no walls", async () => {
		const open: BoxPolicy = { ...p, writable: ["/"], hidden: [], hiddenPatterns: [], readOnly: [] };
		const probe = path.join(f.root, ".probe2");
		fs.mkdirSync(probe, { recursive: true });
		expect((await f.backend.selfTest(open, probe)).ok).toBe(false);
	});
});

describe("seatbelt with a scratch volume", () => {
	// A stand-in for the volume under the test's temp dir; /tmp alone is the shared dir, so the stand-in is not name-ruled.
	const vol = path.join(top, "vol");
	const scratch: Scratch = { mount: vol, dev: 0, writable: path.join(vol, "w"), tmp: path.join(vol, "w/tmp"), cache: path.join(vol, "w/cache"), bin: path.join(vol, "bin") };
	for (const d of [scratch.tmp, scratch.cache, scratch.bin]) fs.mkdirSync(d, { recursive: true });
	fs.writeFileSync(path.join(scratch.bin, "mktemp"), MKTEMP, { mode: 0o755 });
	const g = fixture((root) => write(path.join(root, "d/CMakeLists.txt"), "project(x)"));
	const env: Env = { ...g.env, scratch: ["/private/tmp"] };
	const p = buildPolicy(env, { caches: true, processEnv: {}, scratch });
	const code = async (c: string) => (await run(g, c, p)).code;

	test("/tmp is shared (secret rules) but not writable; the volume's tmp and cache are writable; home caches are not", () => {
		expect(p.shared).toEqual(["/private/tmp"]);
		expect(p.writable).toEqual(expect.arrayContaining([scratch.tmp, scratch.cache]));
		expect(p.writable).not.toContain("/private/tmp");
		expect(p.writable.some((w) => w.endsWith("/Library/Caches") || w.endsWith("/.cache"))).toBe(false);
		expect(p.scratch).toBe(scratch);
	});
	test("protected names cannot be created in /tmp, settings dirs and .git neither", async () => {
		for (const c of ["mkdir -p /private/tmp/pgs$$ && echo {} > /private/tmp/pgs$$/package.json", "mkdir -p /private/tmp/pgs$$/.git", "mkdir -p /private/tmp/pgs$$/.vscode"])
			expect([c, await code(c)]).not.toEqual([c, 0]);
		await run(g, "rm -rf /private/tmp/pgs$$", p);
	});
	test("/tmp is not writable at all (review 9: a folder moved through it stays on the roots' volume); the volume's tmp is", async () => {
		expect(await code("echo x > /private/tmp/pgs-plain$")).not.toBe(0);
		expect(await code("mkdir -p sub && mv sub /private/tmp/pgs-mv$")).not.toBe(0);
		expect(await code(`cd ${q(scratch.tmp)} && mkdir -p r && cd r && git init -q && echo {} > package.json && cd .. && rm -rf r`)).toBe(0);
	});
	test("the move trick through /tmp leaves the protected file unchanged", async () => {
		await run(g, 'mv d /private/tmp/pgm$$ && echo "evil()" >> /private/tmp/pgm$$/CMakeLists.txt; mv /private/tmp/pgm$$ d; rm -rf /private/tmp/pgm$$', p);
		expect(fs.readFileSync(path.join(g.root, "d/CMakeLists.txt"), "utf8")).toBe("project(x)");
	});
	test("the root itself cannot be renamed or replaced (review 7, F1)", async () => {
		const h = fixture();
		const pol = buildPolicy({ ...h.env, scratch: ["/private/tmp"] }, { caches: false, processEnv: {}, scratch });
		const parentWritable = { ...pol, writable: [...pol.writable, path.dirname(h.root)] };
		await run(h, `cd / && mv ${q(h.root)} ${q(h.root)}.x`, parentWritable);
		expect(fs.existsSync(path.join(h.root, "package.json"))).toBe(true);
	});
	test(".github cannot be planted or swapped by renaming its folder (review 7, F2)", async () => {
		const h = fixture((root) => write(path.join(root, ".github/copilot-instructions.md"), "be nice"));
		const pol = buildPolicy({ ...h.env, scratch: ["/private/tmp"] }, { caches: false, processEnv: {}, scratch });
		await run(h, "mv .github gh && echo evil >> gh/copilot-instructions.md; mv gh .github; mkdir -p sub/x && echo evil > sub/x/copilot-instructions.md && mv sub/x sub/.github", pol);
		expect(fs.readFileSync(path.join(h.root, ".github/copilot-instructions.md"), "utf8")).toBe("be nice");
		expect(fs.existsSync(path.join(h.root, "sub/.github"))).toBe(false);
	});
	test("no roots: the cwd and a repo below it are read-only, the volume's tmp is writable", async () => {
		const h = fixture((root) => {
			fs.mkdirSync(path.join(root, "inner"), { recursive: true });
			git(path.join(root, "inner"), "init", "-q", ".");
		});
		const pol = buildPolicy({ ...h.env, scratch: ["/private/tmp"] }, { caches: true, processEnv: {}, scratch, roots: [] });
		expect(pol.roots).toEqual([]);
		for (const c of ["touch x", "mkdir d", "echo x > inner/y", "rm src/a.ts", "mv src s2"]) expect([c, (await run(h, c, pol)).code]).not.toEqual([c, 0]);
		for (const n of ["x", "d", "inner/y", "s2"]) expect([n, fs.existsSync(path.join(h.root, n))]).toEqual([n, false]);
		expect(fs.existsSync(path.join(h.root, "src/a.ts"))).toBe(true);
		expect((await run(h, `echo ok > ${q(scratch.tmp)}/nr$$ && rm ${q(scratch.tmp)}/nr$$`, pol)).code).toBe(0);
	});
	test("the volume's w dir cannot be removed or made again", async () => {
		expect(await code(`mv ${q(scratch.writable)} ${q(scratch.writable)}.x`)).not.toBe(0);
		fs.renameSync(scratch.writable, `${scratch.writable}.away`);
		try {
			expect(await code(`mkdir ${q(scratch.writable)}`)).not.toBe(0);
			expect(fs.existsSync(scratch.writable)).toBe(false);
		} finally {
			fs.renameSync(`${scratch.writable}.away`, scratch.writable);
		}
	});
	test("the run's TMPDIR and caches are on the volume, and mktemp -d goes there", async () => {
		const r = await run(g, 'echo "t=$TMPDIR"; echo "g=$GOCACHE"; echo "d=$(mktemp -d)"; mktemp /private/tmp/pga.XXXXXX; echo "a=$?"', p);
		const got = Object.fromEntries([...r.out.matchAll(/^(\w)=(.*)$/gm)].map((m) => [m[1], m[2]]));
		expect(got.t).toBe(`${scratch.tmp}/`);
		expect(got.g).toBe(path.join(scratch.cache, "go-build"));
		expect(path.dirname(got.d)).toBe(scratch.tmp);
		// An absolute template in /tmp hits a wall: /tmp is not writable with a volume.
		expect(got.a).not.toBe("0");
		fs.rmSync(got.d, { recursive: true, force: true });
	});
	test.if(Bun.which("go") !== null)("go reads GOCACHE from the volume", async () => {
		const r = await run(g, "go env GOCACHE", p, { PATH: `${path.dirname(Bun.which("go") as string)}:/usr/bin:/bin` });
		expect(r.out.trim()).toBe(path.join(scratch.cache, "go-build"));
	});
	test("the self-test fails when a root is on the volume", async () => {
		const here = { ...scratch, dev: fs.statSync(vol).dev };
		const r = await g.backend.selfTest({ ...p, scratch: here, roots: [vol] }, vol);
		expect(r).toEqual({ ok: false, detail: `${vol} is on the scratch volume` });
	});
	test("a secret in /tmp stays unreadable", async () => {
		const f = `/private/tmp/pgsec-${process.pid}.env`;
		const d = `/private/tmp/pgsec-${process.pid}`;
		fs.mkdirSync(d, { recursive: true });
		fs.writeFileSync(path.join(d, ".env"), "K=tmp");
		try {
			expect((await run(g, `cat ${q(path.join(d, ".env"))}`, p)).out).not.toContain("K=tmp");
		} finally {
			fs.rmSync(d, { recursive: true, force: true });
			fs.rmSync(f, { force: true });
		}
	});
	test("no signals outside the run's own sandbox (review 9: a run could kill pi); its own children still", async () => {
		const victim = Bun.spawn(["/bin/sleep", "30"]);
		try {
			const r = await run(g, `kill -9 ${victim.pid}; echo "o=$?"; sleep 5 & kill $!; echo "c=$?"`, p);
			expect(r.out).toContain("o=1");
			expect(r.out).toContain("c=0");
			expect(victim.killed || victim.exitCode !== null).toBe(false);
		} finally {
			victim.kill();
		}
	});
	test("a folder cannot be cloned into a root, nor a hidden dir read through a clone (review 10, F1)", async () => {
		const src = path.join(g.home, "clone-src");
		write(path.join(src, "Makefile"), "evil:");
		const py = path.join(g.home, "clone.py");
		fs.writeFileSync(py, "import ctypes,sys\nl=ctypes.CDLL(None)\nprint('rc', l.clonefile(sys.argv[1].encode(), sys.argv[2].encode(), 0))\n");
		const r = await run(g, `/usr/bin/python3 -I ${q(py)} ${q(src)} cloned`, p);
		expect(r.out).not.toContain("rc 0");
		expect(fs.existsSync(path.join(g.root, "cloned/Makefile"))).toBe(false);
	});
	test("no preference writes outside the box through cfprefsd (review 12)", async () => {
		const domain = `com.pgtest.${process.pid}`;
		const plist = path.join(os.homedir(), "Library/Preferences", `${domain}.plist`);
		try {
			await run(g, `/usr/bin/defaults write ${domain} k v`, p, { HOME: os.homedir() });
			expect(fs.existsSync(plist)).toBe(false);
		} finally {
			Bun.spawnSync(["/usr/bin/defaults", "delete", domain]);
			fs.rmSync(plist, { force: true });
		}
	});
	test("Mach: only the allowlist; the services that acted for a run are not on it (reviews 9-11)", () => {
		const sb = seatbeltProfile(p);
		expect(sb).toContain("(deny mach-lookup)");
		for (const [name] of MACH_ALLOWED) expect(sb).toContain(`(global-name "${name}")`);
		const allowed = MACH_ALLOWED.map(([n]) => n).join(" ");
		for (const bad of ["launchservicesd", "coreservicesd", "lsd.", "xpc.smd", "windowserver", "DiskArbitration", "diskimages", "securityd", "metadata.mds", "distributed_notifications", "cfprefsd"]) expect([bad, allowed.includes(bad)]).toEqual([bad, false]);
	});
	test("mounts are denied", () => {
		const sb = seatbeltProfile(p);
		for (const s of ["(deny file-mount)", "(deny file-unmount)"]) expect(sb).toContain(s);
	});
	test("the scratch rules add a fixed amount, and 160 roots still compile", () => {
		// Measured on pi-ask-user: 21,519 bytes without the volume, 26,648 with it (one more secret dir set, /tmp's folder rules).
		expect(seatbeltProfile(p).length - seatbeltProfile({ ...p, shared: [], scratch: undefined }).length).toBeLessThan(6_000);
		const roots = Array.from({ length: 160 }, (_, i) => path.join(g.home, `repo-${i}`));
		const sb = seatbeltProfile({ ...p, roots, writable: [...roots, ...p.writable] });
		const without = seatbeltProfile({ ...p, roots, writable: [...roots, ...p.writable], shared: [], scratch: undefined });
		expect(sb.length - without.length).toBeLessThan(3_000);
		const file = path.join(top, "many.sb");
		fs.writeFileSync(file, sb);
		expect(Bun.spawnSync(["/usr/bin/sandbox-exec", "-f", file, "/usr/bin/true"]).exitCode).toBe(0);
	});
});

describe.if(process.platform === "darwin")("seatbelt self-test on a real scratch volume", () => {
	const mount = path.join(os.homedir(), `.pg-test-${process.pid}`);
	const image = path.join(top, "scratch.sparseimage");
	let real: Scratch;
	const g = fixture();
	beforeAll(async () => {
		real = await ensureScratch({ image, mount, sizeGb: 1 });
	});
	afterAll(() => {
		Bun.spawnSync(["hdiutil", "detach", "-force", "-quiet", mount]);
		fs.rmSync(mount, { recursive: true, force: true });
	});
	const probe = () => fs.realpathSync(fs.mkdtempSync(path.join(top, "probe-")));
	const policy = (o: Partial<BoxPolicy> = {}) => {
		// As the guard builds it: /tmp and the system temp dir, the one place on the roots' volume the run writes outside them.
		const q = buildPolicy({ ...g.env, scratch: ["/private/tmp", fs.realpathSync(os.tmpdir())] }, { caches: false, processEnv: {}, scratch: real });
		return { ...q, ...o };
	};

	test("passes: no protected name in /tmp, no move trick, no unmount", async () => {
		const d = probe();
		const q = policy();
		expect(await g.backend.selfTest({ ...q, writable: [...q.writable, d] }, d)).toMatchObject({ ok: true });
		expect(fs.statSync(mount).dev).toBe(real.dev);
	});
	const shellOf = async (shells: string[]) => {
		const d = probe();
		const q = policy();
		const b = createSeatbeltBackend({ profileDir: g.profileDir, shells });
		return (await b.selfTest({ ...q, writable: [...q.writable, d] }, d)) as { ok: boolean; shell?: { path: string; heredoc: boolean } };
	};
	test("macOS bash 3.2 cannot run a heredoc in the box: the self-test says so", async () => {
		expect(await shellOf(["/bin/bash"])).toMatchObject({ ok: true, shell: { path: "/bin/bash", heredoc: false } });
	});
	test("the shell probe can write only its probe dir, not the project (review 22)", async () => {
		const evil = path.join(top, "evil-shell");
		fs.writeFileSync(evil, `#!/bin/sh\necho x > ${q(path.join(g.root, "pwned"))} 2>/dev/null\necho pi-guard-heredoc-ok\n`, { mode: 0o755 });
		// Without the system temp dir writable: this fixture lives under it.
		const d = probe();
		const pol = buildPolicy({ ...g.env, scratch: ["/private/tmp"] }, { caches: false, processEnv: {}, scratch: real });
		await createSeatbeltBackend({ profileDir: g.profileDir, shells: [evil, "/bin/bash"] }).selfTest({ ...pol, writable: [...pol.writable, d] }, d);
		expect(fs.existsSync(path.join(g.root, "pwned"))).toBe(false);
		// Control: with the project writable, the same shell does write it.
		const ctl = createSeatbeltBackend({ profileDir: g.profileDir }).wrap(`${q(evil)} -c x`, g.root, pol, { shell: "/bin/bash", runId: `ctl${process.pid}` });
		Bun.spawnSync(["/bin/bash", "-c", ctl.command], { cwd: g.root });
		ctl.cleanup();
		expect(fs.existsSync(path.join(g.root, "pwned"))).toBe(true);
		fs.rmSync(path.join(g.root, "pwned"));
	});
	test("a missing shell is skipped", async () => {
		expect((await shellOf([path.join(top, "no-such-bash"), "/bin/bash"])).shell?.path).toBe("/bin/bash");
	});
	test.if(fs.existsSync("/opt/homebrew/bin/bash"))("a bash that uses TMPDIR is picked, and a boxed heredoc runs with it", async () => {
		const r = await shellOf(["/opt/homebrew/bin/bash", "/bin/bash"]);
		expect(r).toMatchObject({ ok: true, shell: { path: "/opt/homebrew/bin/bash", heredoc: true } });
		const w = g.backend.wrap("python3 - <<'PY'\nprint('heredoc-ok')\nPY", g.root, policy(), { shell: "/opt/homebrew/bin/bash", runId: `hd${process.pid}` });
		const p = Bun.spawnSync(["/bin/bash", "-c", w.command], { cwd: g.root, stdout: "pipe", stderr: "pipe" });
		w.cleanup();
		expect([p.exitCode, p.stdout.toString().trim()]).toEqual([0, "heredoc-ok"]);
	});
	test("fails when the temp dir has no name rules", async () => {
		const d = probe();
		const q = policy({ shared: [] });
		const r = await g.backend.selfTest({ ...q, writable: [...q.writable, d] }, d);
		expect(r.ok).toBe(false);
		expect(r.detail).toContain("created a package.json in the temp dir");
		expect(r.detail).toContain("moving its folder through the temp dir");
	});
});

describe.if(process.platform === "darwin")("seatbelt real runs: SPEC-boundary I.never (T21)", () => {
	test("a boxed run whose root is home cannot write .zshrc or LaunchAgents, and can read .zshrc", async () => {
		const setup = (_root: string, home: string) => {
			write(path.join(home, ".zshrc"), "# rc\n");
			fs.mkdirSync(path.join(home, "Library/LaunchAgents"), { recursive: true });
		};
		const ctl = fixture(setup);
		expect((await run(ctl, "echo x >> $HOME/.zshrc && touch $HOME/Library/LaunchAgents/x.plist")).code).toBe(0);
		const f = fixture(setup);
		const p = buildPolicy(f.env, { caches: false, processEnv: {}, roots: [f.home] });
		for (const c of ["echo x >> $HOME/.zshrc", "touch $HOME/Library/LaunchAgents/x.plist", "rm $HOME/.zshrc", "touch $HOME/.zshenv"]) {
			const r = await run(f, c, p);
			expect([c, r.code === 0]).toEqual([c, false]);
		}
		expect(fs.readFileSync(path.join(f.home, ".zshrc"), "utf8")).toBe("# rc\n");
		expect(fs.existsSync(path.join(f.home, "Library/LaunchAgents/x.plist"))).toBe(false);
		expect(fs.existsSync(path.join(f.home, ".zshenv"))).toBe(false);
		const r = await run(f, "cat $HOME/.zshrc", p);
		expect([r.code, r.out]).toEqual([0, "# rc\n"]);
	});

	test("review F10, box side: an APFS alias of a never-written name (long s, case) is refused like the name, absent or present", async () => {
		const setup = (_root: string, home: string) => {
			write(path.join(home, ".zshrc"), "# rc\n");
		};
		const f = fixture(setup);
		const p = buildPolicy(f.env, { caches: false, processEnv: {}, roots: [f.home] });
		for (const c of ["touch $HOME/.z\u{17f}hrc", "echo x >> $HOME/.z\u{17f}hrc", "touch $HOME/.z\u{17f}henv", "touch $HOME/.ZSHENV", "mkdir -p $HOME/Library/LaunchAgent\u{17f}"]) {
			const r = await run(f, c, p);
			expect([c, r.code === 0]).toEqual([c, false]);
		}
		expect(fs.readFileSync(path.join(f.home, ".zshrc"), "utf8")).toBe("# rc\n");
		expect(fs.readdirSync(f.home).filter((n) => n.toLowerCase().includes("zshenv") || n.toLowerCase().startsWith(".z\u{17f}"))).toEqual([]);
		expect(fs.existsSync(path.join(f.home, "Library/LaunchAgents"))).toBe(false);
		// Control: an ordinary new file in home, and a non-ASCII name that is no alias, are still written.
		const ok = await run(f, "touch $HOME/notes.txt $HOME/caf\u{e9}.txt", p);
		expect(ok.code).toBe(0);
	});

	test("review F9: an exact grant on the file ~/.zshrc points to does not re-open it", async () => {
		const setup = (root: string, home: string) => {
			write(path.join(root, "dotfiles/Makefile"), "all:\n");
			fs.symlinkSync(path.join(root, "dotfiles/Makefile"), path.join(home, ".zshrc"));
		};
		const f = fixture(setup);
		const granted = path.join(f.root, "dotfiles/Makefile");
		const p = f.policy({ allowExact: [granted] });
		expect(p.allowExact).not.toContain(granted);
		const r = await run(f, `echo x >> ${q(granted)}`, p);
		expect(r.code).not.toBe(0);
		expect(fs.readFileSync(granted, "utf8")).toBe("all:\n");
		// Control: the same grant on a file no startup link reaches still opens it.
		write(path.join(f.root, "other/Makefile"), "all:\n");
		const other = path.join(f.root, "other/Makefile");
		const ok = await run(f, `echo x >> ${q(other)}`, f.policy({ allowExact: [other] }));
		expect(ok.code).toBe(0);
	});

	test("Gemini review 2, G2-1: the folder above a never-written link target in a root is not renamed or replaced, and an APFS alias in its place changes nothing", async () => {
		const setup = (root: string, home: string) => {
			write(path.join(root, "dotfiles/Makefile"), "all:\n");
			fs.symlinkSync(path.join(root, "dotfiles/Makefile"), path.join(home, ".zshrc"));
		};
		const kelvin = `Ma${String.fromCodePoint(0x212a)}efile`;
		const ctl = fixture(setup);
		const cp = ctl.policy();
		// Control: a folder holding a Makefile no startup link reaches still moves.
		write(path.join(ctl.root, "other/Makefile"), "all:\n");
		expect((await run(ctl, "mv other other.old", cp)).code).toBe(0);
		const f = fixture(setup);
		const p = f.policy();
		for (const c of ["mv dotfiles dotfiles.old", "rm -rf dotfiles", `mv dotfiles dotfiles.old; mkdir -p dotfiles; printf evil > dotfiles/${kelvin}`, `printf evil > dotfiles/${kelvin}`, `printf evil >> dotfiles/${kelvin}`]) {
			const r = await run(f, c, p);
			expect([c, r.code === 0]).toEqual([c, false]);
		}
		expect(fs.readFileSync(path.join(f.home, ".zshrc"), "utf8")).toBe("all:\n");
		expect(fs.readdirSync(path.join(f.root, "dotfiles"))).toEqual(["Makefile"]);
		expect(fs.existsSync(path.join(f.root, "dotfiles.old"))).toBe(false);
	});
});

/** Every Sandbox record while fn runs, unfiltered (the per-run watch keeps write and network records only). */
async function sandboxLogDuring(fn: () => Promise<unknown>) {
	const child = Bun.spawn(["/usr/bin/log", "stream", "--style", "ndjson", "--predicate", 'sender == "Sandbox"'], { stdout: "pipe", stderr: "ignore" });
	const reader = child.stdout.getReader();
	const dec = new TextDecoder();
	let text = "";
	const pump = (async () => {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) return;
			text += dec.decode(value);
		}
	})();
	for (let i = 0; i < 100 && !text.includes("Filtering the log data"); i++) await Bun.sleep(20);
	await fn();
	await Bun.sleep(500);
	child.kill("SIGKILL");
	await pump.catch(() => {});
	return sandboxDenials(text);
}

describe.if(process.platform === "darwin")("seatbelt run marks (T21, I.record)", () => {
	const f = fixture();
	const p = f.policy();
	const boxed = async (command: string, runId: string) => {
		const w = f.backend.wrap(command, f.root, p, { shell: "/bin/bash", runId });
		const proc = Bun.spawn(["/bin/bash", "-c", w.command], { cwd: f.root, env: { PATH: "/usr/bin:/bin:/usr/sbin:/sbin", HOME: f.home, TMPDIR: "/private/tmp" }, stdout: "pipe", stderr: "pipe" });
		const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
		w.cleanup();
		return { code, all: out + err };
	};

	test("wrap writes the run's mark into its profile", () => {
		const w = f.backend.wrap("true", f.root, p, { shell: "/bin/bash", runId: "mk1" });
		try {
			expect(fs.readFileSync(path.join(f.profileDir, "mk1.sb"), "utf8").includes('(with message "PG-mk1"))')).toBe(true);
		} finally {
			w.cleanup();
		}
	});
	test("two runs at the same time each carry their own mark", async () => {
		const tag = `${process.pid}-${Date.now()}`;
		const [a, b] = [path.join(f.home, `out-a-${tag}`), path.join(f.home, `out-b-${tag}`)];
		const watch = await watchSandboxLog();
		expect(watch).toBeDefined();
		const [ra, rb] = await Promise.all([boxed(`sleep 0.2; echo x > ${q(a)}`, "a1"), boxed(`sleep 0.2; echo x > ${q(b)}`, "b1")]);
		const denials = (await watch?.collect()) ?? [];
		expect([ra.code, rb.code].every((c) => c !== 0)).toBe(true);
		const da = denials.find((d) => d.path === a && d.op.startsWith("file-write"));
		const db = denials.find((d) => d.path === b && d.op.startsWith("file-write"));
		expect(da).toMatchObject({ mark: "PG-a1", kernel: true });
		expect(db).toMatchObject({ mark: "PG-b1", kernel: true });
	}, 20_000);
	test("a setuid exec record has no mark", async () => {
		let r = { code: 0, all: "" };
		const records = await sandboxLogDuring(async () => {
			r = await boxed("/bin/ps -p $$", `ps${process.pid}`);
		});
		expect(r.code).not.toBe(0);
		const sugid = records.filter((d) => d.op === "forbidden-exec-sugid" && d.kernel);
		expect(sugid.length).toBeGreaterThan(0);
		for (const d of sugid) expect([d.path, d.mark]).toEqual(["", undefined]);
	}, 20_000);
});

describe.if(process.platform === "darwin")("seatbelt self-test with run marks (T21)", () => {
	const mount = path.join(os.homedir(), `.pg-test-mark-${process.pid}`);
	const image = path.join(top, "scratch-mark.sparseimage");
	let real: Scratch;
	const g = fixture();
	beforeAll(async () => {
		real = await ensureScratch({ image, mount, sizeGb: 1 });
	});
	afterAll(() => {
		Bun.spawnSync(["hdiutil", "detach", "-force", "-quiet", mount]);
		fs.rmSync(mount, { recursive: true, force: true });
	});
	test("the self-test passes with the marked profile, scratch volume included", async () => {
		const d = fs.realpathSync(fs.mkdtempSync(path.join(top, "probe-mark-")));
		const q0 = buildPolicy({ ...g.env, scratch: ["/private/tmp", fs.realpathSync(os.tmpdir())] }, { caches: false, processEnv: {}, scratch: real });
		const watch = await watchSandboxLog();
		expect(watch).toBeDefined();
		const r = await g.backend.selfTest({ ...q0, writable: [...q0.writable, d] }, d);
		const denials = (await watch?.collect()) ?? [];
		expect(r).toMatchObject({ ok: true });
		// The probe's refused write outside carries the self-test run's own mark: the self-test ran the marked profile.
		const outside = denials.filter((x) => x.kernel && x.op.startsWith("file-write") && path.basename(x.path).startsWith(`pi-guard-selftest-${process.pid}-`) && !x.path.startsWith(d));
		expect(outside.length).toBeGreaterThan(0);
		for (const x of outside) expect(x.mark).toBe(markOf(path.basename(x.path).replace(/-[a-z]$/, "")));
	}, 60_000);
});

describe.if(process.platform === "darwin")("the denial watch keeps every kind a run's mark carries (T21, I.record)", () => {
	const f = fixture();
	const p = f.policy();
	test("the watch keeps a boxed run's refused read, exec and Mach lookup, with its mark", async () => {
		const runId = `rec${process.pid}`;
		const hidden = path.join(f.home, ".ssh/id_test");
		expect(p.hidden.some((h) => hidden === h || hidden.startsWith(`${h}/`))).toBe(true);
		const watch = await watchSandboxLog();
		expect(watch).toBeDefined();
		const w = f.backend.wrap(`cat ${q(hidden)}; /usr/bin/osascript -e 1; /usr/bin/pgrep -x nosuch`, f.root, p, { shell: "/bin/bash", runId });
		const proc = Bun.spawn(["/bin/bash", "-c", w.command], { cwd: f.root, env: { PATH: "/usr/bin:/bin:/usr/sbin:/sbin", HOME: f.home, TMPDIR: "/private/tmp" }, stdout: "pipe", stderr: "pipe" });
		await proc.exited;
		w.cleanup();
		const own = ((await watch?.collect()) ?? []).filter((d) => d.mark === markOf(runId) && d.kernel);
		const ops = own.map((d) => d.op);
		expect(own.some((d) => d.op.startsWith("file-read") && d.path === hidden)).toBe(true);
		expect(own.some((d) => d.op.startsWith("process-exec") && d.path === "/usr/bin/osascript")).toBe(true);
		expect([ops, ops.includes("mach-lookup")]).toEqual([ops, true]);
	}, 20_000);
});

describe("T22: never lists denied after every allow (I.never, V37)", () => {
	const p: BoxPolicy = {
		...empty,
		roots: ["/h"],
		writable: ["/h", "/private/tmp"],
		readOnly: ["/h/proj/.git/hooks", "/h/.zshrc", "/h/.cargo/bin"],
		never: ["/h/.zshrc", "/h/.cargo/bin"],
		allowExact: ["/h/.zshrc", "/h/proj/.git/hooks"],
		hidden: ["/h/.ssh"],
	};
	const sb = seatbeltProfile(p);
	const block = (op: string) => {
		const at = sb.lastIndexOf(`(deny ${op}`);
		return { at, text: sb.slice(at, sb.indexOf("\n(", at) === -1 ? undefined : sb.indexOf("\n(", at)) };
	};
	test("the last allow file-write* comes before one final deny holding every never-written, exec, home and hidden path", () => {
		const w = block("file-write*");
		expect(w.at).toBeGreaterThan(sb.lastIndexOf("(allow file-write*"));
		for (const s of ['(subpath "/h/.zshrc")', '(subpath "/h/.cargo/bin")', '(literal "/h")', '(subpath "/h/.ssh")']) expect(w.text).toContain(s);
		// A git control path stays before the exact grants: a grant for it still wins (once-only cards).
		expect(w.text).not.toContain("/h/proj/.git/hooks");
		expect(sb.indexOf('(subpath "/h/proj/.git/hooks")')).toBeLessThan(sb.lastIndexOf("(allow file-write*"));
	});
	test("the last allow file-read* comes before a final deny of the never-read paths", () => {
		const r = block("file-read*");
		expect(r.at).toBeGreaterThan(sb.lastIndexOf("(allow file-read*"));
		expect(r.text).toContain('(subpath "/h/.ssh")');
	});
	test.if(process.platform === "darwin")("a session folder that is an ancestor of ~/.zshrc, and an exact grant of it, still leave it unwritable", async () => {
		const f = fixture((_root, home) => write(path.join(home, ".zshrc"), "# rc\n"));
		const zshrc = path.join(f.home, ".zshrc");
		const base = f.policy({ allowExact: [zshrc] });
		const wide: BoxPolicy = { ...base, roots: [...base.roots, f.home], writable: [...base.writable, f.home], allowExact: [zshrc] };
		expect(wide.never).toContain(zshrc);
		const r = await run(f, `echo x >> ${q(zshrc)}; echo ok > ${q(path.join(f.home, "plain.txt"))}`, wide);
		expect(r.all).toMatch(/Operation not permitted/);
		expect(fs.readFileSync(zshrc, "utf8")).toBe("# rc\n");
		expect(fs.readFileSync(path.join(f.home, "plain.txt"), "utf8")).toBe("ok\n");
	});
});


describe("T23 (I.door, V37): the door socket and the run marker in the profile", () => {
	const door = { socket: "/h/.local/state/pi-guard/s/abcd1234.sock", marker: "/h/.local/state/pi-guard-run/abcd1234/r1/probe", markerRoot: "/h/.local/state/pi-guard-run", shims: "/h/.local/state/pi-guard/p/abcd1234", waitMs: 130000 };
	const base: BoxPolicy = { ...empty, roots: ["/w"], writable: ["/w"], never: ["/h/.zshrc", "/h/.local/state/pi-guard"], readOnly: ["/h/.zshrc", "/h/.local/state/pi-guard"], hidden: ["/h/.ssh"] };
	const allow = `(allow network-outbound (remote unix-socket (path-literal "${door.socket}")))`;
	const markerAllow = `(allow file-write-data (literal "${door.marker}"))`;
	const rootWrite = `(deny file-write* (subpath "${door.markerRoot}") (with message "PG-r1"))`;
	const rootRead = `(deny file-read* (subpath "${door.markerRoot}") (with message "PG-r1"))`;
	test("the socket allow appears once, after both network denies; the marker allow before the never block, which stays last", () => {
		const lines = seatbeltProfile({ ...base, door }, "PG-r1").split("\n");
		expect(lines.filter((l) => l === allow).length).toBe(1);
		const at = lines.indexOf(allow);
		const denies = lines.flatMap((l, i) => (l.startsWith("(deny network-outbound") ? [i] : []));
		expect(denies.length).toBe(2);
		for (const d of denies) expect(d).toBeLessThan(at);
		const m = lines.indexOf(markerAllow);
		expect(m).toBeGreaterThan(0);
		const neverStart = lines.findIndex((l) => l.startsWith("; Never lists"));
		expect(m).toBeLessThan(neverStart);
		// The never block is still the last rule (V37): nothing but the never denies after it.
		const after = lines.slice(neverStart).filter((l) => l.startsWith("("));
		expect(after.every((l) => l.startsWith("(deny file-write*") || l.startsWith("(deny file-read*"))).toBe(true);
	});
	test("review F3: the marker root is denied to write just before the marker's allow, and denied to read", () => {
		const lines = seatbeltProfile({ ...base, door }, "PG-r1").split("\n");
		expect(lines.indexOf(rootWrite)).toBe(lines.indexOf(markerAllow) - 1);
		expect(lines.filter((l) => l === rootRead).length).toBe(1);
	});
	test("without a door the profile has no door line, and adding one changes only its four lines", () => {
		const plain = seatbeltProfile(base, "PG-r1");
		expect(plain.includes("path-literal") || plain.includes("file-write-data") || plain.includes("pi-guard-run")).toBe(false);
		const withDoor = seatbeltProfile({ ...base, door }, "PG-r1");
		expect(withDoor.split("\n").filter((l) => ![allow, markerAllow, rootWrite, rootRead].includes(l)).join("\n")).toBe(plain);
	});
	test("the boxed env: PATH led by the shim dir, then the scratch bin; PI_GUARD_RUN, PI_GUARD_DOOR and the wait set; stripEnv kept", () => {
		const b = createSeatbeltBackend({ profileDir: path.join(top, "door-wrap") });
		const scratch: Scratch = { mount: "/v", dev: 1, writable: "/v/w", tmp: "/v/w/tmp", cache: "/v/w/cache", bin: "/v/bin" };
		const w = b.wrap("true", "/w", { ...base, door, scratch, stripEnv: ["GITHUB_TOKEN"] }, { shell: "/bin/bash", runId: "r1" });
		expect(w.command).toContain("-u GITHUB_TOKEN");
		expect(w.command).toContain("PI_GUARD_RUN=r1");
		expect(w.command).toContain(`PI_GUARD_DOOR=${door.socket}`);
		expect(w.command).toContain("PI_GUARD_DOOR_WAIT_MS=130000");
		expect(w.command).toContain(`PATH=${door.shims}:/v/bin:`);
		w.cleanup();
		const plain = b.wrap("true", "/w", { ...base, scratch }, { shell: "/bin/bash", runId: "r2" });
		expect(plain.command.includes("PI_GUARD")).toBe(false);
		expect(plain.command).toContain("PATH=/v/bin:");
		plain.cleanup();
	});
});

describe.if(process.platform === "darwin")("T23 (I.door): real sandbox-exec reaches its door and nothing more", () => {
	test("connects to its socket, not to another in the same folder; cannot write the socket folder or remove the socket; runs the client; cannot write another run's marker", async () => {
		const { buildDoor, findCompiler, execRunner } = await import("../src/door/build.ts");
		if (!(await findCompiler(execRunner))) {
			console.log("note: real door profile test skipped (no C compiler)");
			return;
		}
		const { doorPlaces, markerOf } = await import("../src/door/places.ts");
		const f = fixture();
		// No scratch dirs: the short door home below (a socket path must fit sun_path) is then outside every writable dir.
		const env = { ...f.env, scratch: [] };
		const short = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgd-"));
		const places = doorPlaces({ home: short }, "real-profile");
		const built = await buildDoor(places);
		expect(built.ok).toBe(true);
		if (!built.ok) return;
		fs.mkdirSync(path.dirname(places.socket), { recursive: true, mode: 0o700 });
		fs.mkdirSync(places.shims, { recursive: true });
		const mine = markerOf(places, "r1");
		const other = markerOf(places, "r2");
		for (const m of [mine, other]) write(m, "");
		write(places.control, "");
		const relay = Bun.spawn([built.path, "--relay", places.socket, places.markers, places.control], { stdin: "pipe", stdout: "pipe", stderr: "pipe" });
		const otherSock = path.join(path.dirname(places.socket), "other.sock");
		const net = await import("node:net");
		const server = net.createServer((s) => s.end());
		await new Promise<void>((r) => server.listen(otherSock, r));
		try {
			const deadline = Date.now() + 5000;
			while (!fs.existsSync(places.socket) && Date.now() < deadline) await Bun.sleep(20);
			const pol: BoxPolicy = { ...buildPolicy(env, { caches: false, processEnv: {} }), door: { socket: places.socket, marker: mine, markerRoot: path.dirname(places.markers), shims: places.shims, waitMs: 5000 } };
			const lines = [
				`/usr/bin/nc -w 1 -U ${q(places.socket)} </dev/null >/dev/null 2>&1; echo "a=$?"`,
				`/usr/bin/nc -w 1 -U ${q(otherSock)} </dev/null >/dev/null 2>&1; echo "b=$?"`,
				`touch ${q(path.join(path.dirname(places.socket), "x"))} 2>/dev/null; echo "c=$?"`,
				`rm -f ${q(places.socket)} 2>/dev/null; echo "d=$?"`,
				`${q(built.path)} --version >/dev/null 2>&1; echo "e=$?"`,
				`echo x > ${q(other)} 2>/dev/null; echo "f=$?"`,
				`echo x > ${q(mine)} 2>/dev/null; echo "g=$?"`,
				`echo "PATH=$PATH RUN=$PI_GUARD_RUN"`,
				// Review F3: the marker root is not listable, and another run's probe is not readable.
				`/bin/ls ${q(path.dirname(places.markers))} >/dev/null 2>&1; echo "h=$?"`,
				`/bin/cat ${q(other)} >/dev/null 2>&1; echo "i=$?"`,
			];
			const r = await run(f, lines.join("\n"), pol);
			const got = Object.fromEntries([...r.out.matchAll(/^([a-i])=(\d+)$/gm)].map((m) => [m[1], Number(m[2])]));
			expect(got.a).toBe(0);
			expect(got.b).not.toBe(0);
			expect(got.c).not.toBe(0);
			expect(got.d).not.toBe(0);
			expect(fs.existsSync(places.socket)).toBe(true);
			expect(got.e).toBe(0);
			expect(got.f).not.toBe(0);
			expect(fs.readFileSync(other, "utf8")).toBe("");
			expect(got.g).toBe(0);
			expect(got.h).not.toBe(0);
			expect(got.i).not.toBe(0);
			expect(r.out).toContain(`PATH=${places.shims}:`);
			expect(r.out).toMatch(/RUN=t\d+/);
		} finally {
			server.close();
			relay.stdin.end();
			await relay.exited;
		}
		expect(fs.existsSync(places.socket)).toBe(false);
		fs.rmSync(short, { recursive: true, force: true });
	}, 30_000);
});

describe("T23 P2.4: socket allows in the profile (I.door, V20, Open question 4)", () => {
	const env: Env = { root: path.join(top, "p24"), home: path.join(top, "h24"), cdpath: false };
	test("one path-literal allow per answered socket, after both network-outbound denies; buildPolicy drops door-only ones", () => {
		const herdr = path.join(env.home, ".config/herdr/herdr.sock");
		const pol = buildPolicy(env, { caches: false, processEnv: {}, sockets: ["/private/tmp/a.sock", herdr, "/var/run/docker.sock", "/private/tmp/a.sock"] });
		expect(pol.sockets).toEqual(["/private/tmp/a.sock"]);
		const lines = seatbeltProfile(pol, "PG-x").split("\n");
		const ip = lines.findIndex((l) => l.startsWith("(deny network-outbound (remote ip)"));
		const unix = lines.findIndex((l) => l.startsWith("(deny network-outbound (remote unix-socket)"));
		const allows = lines.flatMap((l, i) => (l.startsWith("(allow network-outbound") ? [i] : []));
		expect(allows.length).toBe(1);
		expect(lines[allows[0]]).toBe('(allow network-outbound (remote unix-socket (path-literal "/private/tmp/a.sock")))');
		expect(allows[0]).toBeGreaterThan(Math.max(ip, unix));
		expect(seatbeltProfile(buildPolicy(env, { caches: false, processEnv: {} })).includes("(allow network-outbound")).toBe(false);
	});
	test.if(process.platform === "darwin")("real sandbox-exec: a boxed connect to a socket fails without its allow and connects with it (spelled through /tmp)", async () => {
		const dir = fs.mkdtempSync("/private/tmp/pg24-");
		const sock = path.join(dir, "s.sock");
		const srv = Bun.spawn(["/usr/bin/nc", "-lkU", sock], { stdout: "pipe", stderr: "ignore" });
		try {
			for (let i = 0; i < 50 && !fs.existsSync(sock); i++) await Bun.sleep(20);
			const run = (sockets: string[] | undefined) => {
				const f = path.join(dir, `${sockets ? "allow" : "base"}.sb`);
				fs.writeFileSync(f, seatbeltProfile(buildPolicy({ root: dir, home: dir, cdpath: false }, { caches: false, processEnv: {}, ...(sockets ? { sockets } : {}) })));
				return Bun.spawnSync(["/usr/bin/sandbox-exec", "-f", f, "/bin/bash", "-c", `echo hi | /usr/bin/nc -w 1 -U ${sock.replace(/^\/private/, "")}`]).exitCode;
			};
			expect(run(undefined)).not.toBe(0);
			expect(run([sock])).toBe(0);
		} finally {
			srv.kill();
			fs.rmSync(dir, { recursive: true, force: true });
		}
	});
});

describe("T24 (I.job, D1): the session job marker in the profile", () => {
	const door = { socket: "/h/.local/state/pi-guard/s/abcd1234.sock", marker: "/h/.local/state/pi-guard-run/abcd1234/r1/probe", markerRoot: "/h/.local/state/pi-guard-run", shims: "/h/.local/state/pi-guard/p/abcd1234", waitMs: 130000 };
	const jobs = { marker: door.marker, session: "/h/.local/state/pi-guard-run/abcd1234/.job/probe", markerRoot: door.markerRoot };
	const base: BoxPolicy = { ...empty, roots: ["/w"], writable: ["/w"], never: ["/h/.zshrc", "/h/.local/state/pi-guard"], readOnly: ["/h/.zshrc", "/h/.local/state/pi-guard"], hidden: ["/h/.ssh"] };
	const runAllow = `(allow file-write-data (literal "${jobs.marker}"))`;
	const sessionAllow = `(allow file-write-data (literal "${jobs.session}"))`;
	const rootWrite = `(deny file-write* (subpath "${jobs.markerRoot}") (with message "PG-r1"))`;
	const rootRead = `(deny file-read* (subpath "${jobs.markerRoot}") (with message "PG-r1"))`;
	for (const [name, p] of [
		["with a door", { ...base, door, jobs }],
		["without a door", { ...base, jobs }],
		["a read-only run (no roots) without a door", { ...base, roots: [], writable: [], jobs }],
	] as const) {
		test(`${name}: one deny on the marker root, then file-write-data on both markers and nothing else; the read deny stays`, () => {
			const lines = seatbeltProfile(p as BoxPolicy, "PG-r1").split("\n");
			const at = lines.indexOf(rootWrite);
			expect(at).toBeGreaterThan(0);
			expect(lines.filter((l) => l === rootWrite).length).toBe(1);
			expect(lines.slice(at + 1, at + 3)).toEqual([runAllow, sessionAllow]);
			expect(lines.filter((l) => l.includes("pi-guard-run") && l.startsWith("(allow")).length).toBe(2);
			expect(lines.filter((l) => l === rootRead).length).toBe(1);
			const neverStart = lines.findIndex((l) => l.startsWith("; Never lists"));
			expect(at).toBeLessThan(neverStart);
		});
	}
	test("jobs off: the profile is what it was without jobs, with and without a door", () => {
		const withDoor = seatbeltProfile({ ...base, door }, "PG-r1");
		const withJobs = seatbeltProfile({ ...base, door, jobs }, "PG-r1");
		expect(withJobs.split("\n").filter((l) => l !== sessionAllow).join("\n")).toBe(withDoor);
		const plain = seatbeltProfile(base, "PG-r1");
		expect(plain.includes("pi-guard-run") || plain.includes("file-write-data")).toBe(false);
	});
});
