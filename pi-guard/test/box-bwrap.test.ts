import { afterAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { bwrapArgs, createBwrapBackend, SECCOMP_FD } from "../src/box/bwrap.ts";
import { applyOverlay, snapshotHashes } from "../src/box/overlay.ts";
import { buildPolicy } from "../src/box/policy.ts";
import { AUDIT_ARCH, seccompFilter, SECCOMP_RET } from "../src/box/seccomp.ts";
import type { BoxPolicy, Wrapped } from "../src/box/types.ts";
import type { Env } from "../src/effects.ts";
import { SECRET_BASENAME } from "../src/effects.ts";
import { parseCommand } from "../src/parse.ts";

const linux = process.platform === "linux";
// On Linux the box mounts a fresh tmpfs on /tmp, so fixtures live under /var/tmp to stay visible to the box.
const top = fs.realpathSync(fs.mkdtempSync(path.join(linux ? "/var/tmp" : os.tmpdir(), "box-bw-")));
afterAll(() => {
	execFileSync("chmod", ["-R", "u+rwx", top]);
	fs.rmSync(top, { recursive: true, force: true });
});
const write = (file: string, text = "x") => {
	fs.mkdirSync(path.dirname(file), { recursive: true });
	fs.writeFileSync(file, text);
};
const git = (cwd: string, ...args: string[]) => execFileSync("git", args, { cwd, stdio: "pipe" }).toString();

const empty: BoxPolicy = {
	home: "/h", roots: [], project: [], writable: [], readOnly: [], never: [], checkpointRoots: [], shared: [], allowExact: [], hidden: [], hiddenPatterns: [], ipcHidden: [], stripEnv: [], network: "none",
};

describe("bwrapArgs", () => {
	const base = path.join(top, "args dir");
	const root = path.join(base, "my proj");
	const cache = path.join(base, "cache dir");
	const ro = path.join(base, "tools bin");
	const hidDir = path.join(base, "home/.ssh");
	const hidFile = path.join(base, "home/.netrc");
	const inRootHidden = path.join(root, ".env");
	const run = path.join(base, "run");
	for (const d of [root, cache, ro, hidDir, path.join(base, "ipc"), run]) fs.mkdirSync(d, { recursive: true });
	write(hidFile);
	write(inRootHidden);
	fs.symlinkSync(hidDir, path.join(base, "home/ssh-link"));
	const p: BoxPolicy = {
		...empty,
		home: path.join(base, "home"),
		roots: [root],
		writable: [root, "/tmp", cache],
		readOnly: [path.join(root, ".git/hooks"), ro, path.join(base, "missing-ro")],
		hidden: [hidDir, hidFile, inRootHidden, path.join(base, "home/ssh-link"), path.join(base, "home/.aws"), path.join(hidDir, "id_x")],
		ipcHidden: [path.join(base, "ipc"), path.join(base, "no-ipc")],
		stripEnv: ["GITHUB_TOKEN"],
	};
	const ov = [{ root, upper: path.join(run, "upper/0"), work: path.join(run, "work/0") }];
	const a = bwrapArgs(p, root, ov, { nullFile: path.join(run, "null"), hide: [run] });
	const at = (...seq: string[]) => a.findIndex((_, i) => seq.every((s, j) => a[i + j] === s));

	test("starts from a read-only root with fresh dev, proc and tmp", () => {
		expect(a.slice(0, 7)).toEqual(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]);
		expect(at("--tmpfs", "/tmp")).toBe(7);
	});
	test("tmpfs /tmp comes before the scratch and cache re-binds, and /tmp itself is not re-bound", () => {
		expect(at("--bind", cache, cache)).toBeGreaterThan(at("--tmpfs", "/tmp"));
		expect(at("--bind", "/tmp", "/tmp")).toBe(-1);
		expect(at("--bind", root, root)).toBe(-1);
	});
	test("each root is an overlay, and hidden paths come after the roots", () => {
		const o = at("--overlay-src", root, "--overlay", ov[0].upper, ov[0].work, root);
		expect(o).toBeGreaterThan(at("--bind", cache, cache));
		expect(at("--tmpfs", hidDir)).toBeGreaterThan(o);
		expect(at("--ro-bind", path.join(run, "null"), hidFile)).toBeGreaterThan(o);
		expect(at("--ro-bind", path.join(run, "null"), inRootHidden)).toBeGreaterThan(o);
	});
	test("read-only paths outside the roots are bound read-only; missing ones and ones inside roots are skipped", () => {
		expect(at("--ro-bind", ro, ro)).toBeGreaterThan(at("--bind", cache, cache));
		expect(a).not.toContain(path.join(base, "missing-ro"));
		expect(a).not.toContain(path.join(root, ".git/hooks"));
	});
	test("missing, symlinked and nested hidden entries are skipped (bwrap cannot mount there)", () => {
		expect(a).not.toContain(path.join(base, "home/ssh-link"));
		expect(a).not.toContain(path.join(base, "home/.aws"));
		expect(a).not.toContain(path.join(hidDir, "id_x"));
		expect(at("--tmpfs", path.join(base, "ipc"))).toBeGreaterThan(-1);
		expect(a).not.toContain(path.join(base, "no-ipc"));
	});
	test("the run dir is hidden, env is stripped, and namespaces, seccomp and chdir close the list", () => {
		expect(at("--tmpfs", run)).toBeGreaterThan(at("--overlay-src", root));
		expect(at("--unsetenv", "GITHUB_TOKEN")).toBeGreaterThan(-1);
		expect(a.slice(-9)).toEqual(["--unshare-net", "--unshare-pid", "--unshare-ipc", "--die-with-parent", "--new-session", "--seccomp", String(SECCOMP_FD), "--chdir", root]);
	});
	test("no roots: no overlay, the cwd stays read-only, and chdir still closes the list", () => {
		const z = bwrapArgs({ ...p, roots: [], writable: ["/tmp", cache] }, root, [], { nullFile: path.join(run, "null"), hide: [run] });
		expect(z).not.toContain("--overlay-src");
		expect(z.findIndex((_, i) => z[i] === "--bind" && z[i + 1] === root)).toBe(-1);
		expect(z.slice(-2)).toEqual(["--chdir", root]);
	});
	test("paths with spaces stay one argv item", () => {
		expect(a).toContain(root);
		expect(a).toContain(cache);
		expect(a).toContain(ov[0].upper);
		expect(a.filter((x) => x.includes(" ")).every((x) => x.startsWith(base))).toBe(true);
	});
});

describe("bwrap wrap", () => {
	const home = path.join(top, "unit-home");
	const root = path.join(top, "unit proj");
	fs.mkdirSync(root, { recursive: true });
	const workDir = path.join(home, ".pi/agent/pi-guard/box");
	const b = createBwrapBackend({ workDir });
	const p: BoxPolicy = { ...empty, home, roots: [root], writable: [root], stripEnv: ["GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY"] };
	const env = { home, cdpath: false };
	const prefix = "shopt -s expand_aliases";

	test("wrap round-trips awkward commands", () => {
		for (const original of ["cat <<'EOF'\nit's $HOME\nEOF", "echo it's", "echo a\necho b", "printf %s $'a\\nb'", "echo '\\'' \"q\""]) {
			const w = b.wrap(original, root, p, { shell: "/bin/bash", prefix, runId: "rt" });
			const parsed = parseCommand(w.command, root, env);
			const bw = parsed.commands.find((c) => c.program === "bwrap");
			expect(bw).toBeDefined();
			expect(bw?.args.at(-1)).toBe(`${prefix}\n${original}`);
			expect(bw?.args.at(-2)).toBe("-c");
			expect(bw?.args.at(-3)).toBe("/bin/bash");
			expect(w.mode).toBe("overlay");
			w.cleanup();
		}
	});
	test("without a prefix the -c argument is the command", () => {
		const w = b.wrap("echo hi", root, p, { shell: "/bin/bash", runId: "np" });
		expect(parseCommand(w.command, root, env).commands.find((c) => c.program === "bwrap")?.args.at(-1)).toBe("echo hi");
		w.cleanup();
	});
	test("overlay dirs live in the run dir under the work dir, the seccomp filter comes in on its fd, and cleanup removes it all", () => {
		const w = b.wrap("true", root, p, { shell: "/bin/bash", runId: "ov" });
		const run = path.join(workDir, "ov");
		expect(w.overlay).toEqual([{ root, upper: path.join(run, "upper/0"), work: path.join(run, "work/0") }]);
		for (const o of w.overlay ?? []) expect([fs.statSync(o.upper).isDirectory(), fs.statSync(o.work).isDirectory()]).toEqual([true, true]);
		expect(fs.statSync(run).mode & 0o777).toBe(0o700);
		expect(w.command.startsWith("/usr/bin/bwrap ")).toBe(true);
		expect(w.command).toContain("--unsetenv GITHUB_TOKEN");
		expect(w.command).toMatch(new RegExp(`${SECCOMP_FD}< \\S*seccomp\\.bpf$`));
		// The kernel leaves work/work at mode 000; cleanup must still remove it.
		fs.mkdirSync(path.join(run, "work/0/work"), { mode: 0 });
		w.cleanup();
		expect(fs.existsSync(run)).toBe(false);
	});
	test("a bad runId is refused", () => expect(() => b.wrap("true", root, p, { shell: "/bin/bash", runId: "../x" })).toThrow());
});

/** A tiny classic-BPF interpreter for the subset the filter uses. */
function runBpf(prog: Buffer, data: { nr: number; arch: number; args?: bigint[] }): number {
	const buf = Buffer.alloc(64);
	buf.writeUInt32LE(data.nr >>> 0, 0);
	buf.writeUInt32LE(data.arch >>> 0, 4);
	(data.args ?? []).forEach((v, i) => buf.writeBigUInt64LE(v, 16 + 8 * i));
	let acc = 0;
	for (let pc = 0; pc < prog.length / 8; ) {
		const code = prog.readUInt16LE(pc * 8), jt = prog[pc * 8 + 2], jf = prog[pc * 8 + 3], k = prog.readUInt32LE(pc * 8 + 4);
		if (code === 0x20) { acc = buf.readUInt32LE(k); pc++; }
		else if (code === 0x15) pc += 1 + (acc === k ? jt : jf);
		else if (code === 0x35) pc += 1 + (acc >= k ? jt : jf);
		else if (code === 0x06) return k;
		else throw new Error(`unknown op ${code.toString(16)}`);
	}
	throw new Error("fell off the end");
}

describe("seccomp filter", () => {
	const EPERM = SECCOMP_RET.ERRNO | 1;
	for (const [arch, socketNr, socketpairNr, audit] of [["x64", 41, 53, AUDIT_ARCH.x64], ["arm64", 198, 199, AUDIT_ARCH.arm64]] as const) {
		test(`${arch}: AF_UNIX sockets fail with EPERM, other sockets and socketpair pass, io_uring_setup fails`, () => {
			const prog = seccompFilter(arch);
			expect(prog).toBeDefined();
			const f = (nr: number, args: bigint[] = [], a: number = audit) => runBpf(prog as Buffer, { nr, arch: a, args });
			expect(f(socketNr, [1n, 1n, 0n])).toBe(EPERM);
			expect(f(socketNr, [0x100000001n, 1n, 0n])).toBe(EPERM);
			expect(f(socketNr, [2n, 1n, 0n])).toBe(SECCOMP_RET.ALLOW);
			expect(f(socketNr, [10n, 1n, 0n])).toBe(SECCOMP_RET.ALLOW);
			expect(f(socketpairNr, [1n, 1n, 0n])).toBe(SECCOMP_RET.ALLOW);
			expect(f(425)).toBe(EPERM);
			expect(f(0)).toBe(SECCOMP_RET.ALLOW);
			expect(f(socketNr, [1n], 0x40000003)).toBe(SECCOMP_RET.KILL_PROCESS);
		});
	}
	test("x64: x32 syscall numbers are refused", () => {
		const prog = seccompFilter("x64") as Buffer;
		expect(runBpf(prog, { nr: 0x40000000 + 41, arch: AUDIT_ARCH.x64, args: [1n] })).not.toBe(SECCOMP_RET.ALLOW);
		expect(runBpf(prog, { nr: 0x40000000, arch: AUDIT_ARCH.x64 })).not.toBe(SECCOMP_RET.ALLOW);
	});
	test("an unknown arch has no filter", () => expect(seccompFilter("ia32")).toBeUndefined());
});

describe("bwrap walls", () => {
	const b = createBwrapBackend({ workDir: path.join(top, "walls") });
	const p: BoxPolicy = { ...empty, roots: ["/w"], writable: ["/w"], readOnly: ["/w/.git/hooks"], hidden: ["/h/.ssh", "/w/.env"], hiddenPatterns: SECRET_BASENAME };
	test("an EPERM naming no path (herdr's unix socket under the seccomp filter) is an unknown wall (feedback F1)", () => {
		const line = 'Error: Os { code: 1, kind: PermissionDenied, message: "Operation not permitted" }';
		expect(b.walls(line, p)).toEqual([{ kind: "other", text: line, unknown: true }]);
	});
	test("reads read-only-fs, hidden-read and network walls from tool output", () => {
		const out = [
			"touch: cannot touch '/h/evil': Read-only file system",
			"/bin/bash: line 1: /h/x.txt: Read-only file system",
			"mkdir: cannot create directory '/h/d': Read-only file system",
			"mv: cannot move 'a' to '/h/m': Read-only file system",
			"error: could not lock config file /h/.gitconfig: Read-only file system",
			"PermissionError: [Errno 30] Read-only file system: '/h/py'",
			"Error: EROFS: read-only file system, open '/h/js'",
			"cat: .env: Permission denied",
			"cat: /h/.ssh/id_x: No such file or directory",
			"cat: /w/other: No such file or directory",
			"curl: (7) Failed to connect to 127.0.0.1 port 1 after 0 ms: Couldn't connect to server",
		].join("\n");
		const w = b.walls(out, p);
		for (const x of ["/h/evil", "/h/x.txt", "/h/d", "/h/m", "/h/.gitconfig", "/h/py", "/h/js"]) expect(w).toContainEqual({ kind: "path", path: x, op: "write" });
		expect(w).toContainEqual({ kind: "path", path: ".env", op: "read" });
		expect(w).toContainEqual({ kind: "path", path: "/h/.ssh/id_x", op: "read" });
		expect(w.some((x) => x.kind === "path" && x.path === "/w/other")).toBe(false);
		expect(w).toContainEqual({ kind: "network" });
		expect(b.walls("all good\n", p)).toEqual([]);
	});
	test("under --unshare-net a refused or unreachable connect is a network wall (wording probed on oma)", () => {
		for (const line of [
			"ConnectionRefusedError: [Errno 111] Connection refused",
			"OSError: [Errno 101] Network is unreachable",
			"Error: connect ECONNREFUSED 127.0.0.1:45321",
			"Error: connect ENETUNREACH 1.1.1.1:80 - Local (0.0.0.0:0)",
			"TypeError: ECONNREFUSED: Unable to connect. Is the computer able to access the url?",
			"TypeError: ENETUNREACH: Was there a typo in the url or port?",
			"curl: (7) Failed to connect to 127.0.0.1:45321 after 0 ms: Could not connect to server",
			"bash: line 1: /dev/tcp/127.0.0.1/45321: Connection refused",
			"dial tcp 127.0.0.1:45321: connect: connection refused",
			"dial tcp 1.1.1.1:80: connect: network is unreachable",
		])
			expect([line, b.walls(line, p)]).toEqual([line, [{ kind: "network" }]]);
	});
});

/** A temp home holding a git project with one commit, never the real ~. */
function fixture(setup?: (root: string, home: string) => void) {
	const home = path.join(top, `home-${fs.readdirSync(top).length}`);
	const root = path.join(home, "proj");
	write(path.join(root, "package.json"), "{}");
	write(path.join(root, ".env"), "K=v");
	write(path.join(root, "src/a.ts"), "a");
	write(path.join(root, "b.txt"), "b");
	write(path.join(root, "docs/readme.md"), "r");
	write(path.join(root, "config/Makefile"), "all:");
	git(root, "init", "-q", ".");
	git(root, "config", "user.name", "t");
	git(root, "config", "user.email", "t@t");
	git(root, "commit", "-q", "--allow-empty", "-m", "i");
	write(path.join(root, ".git/extra.cfg"), "[x]\n\ty = 1\n");
	fs.appendFileSync(path.join(root, ".git/config"), "[include]\n\tpath = extra.cfg\n");
	fs.mkdirSync(path.join(root, ".git/hooks"), { recursive: true });
	write(path.join(home, ".ssh/id_test"), "KEY");
	setup?.(root, home);
	const env: Env = { root, home, cdpath: false, scratch: ["/tmp"] };
	const workDir = path.join(home, ".pi/agent/pi-guard/box");
	const backend = createBwrapBackend({ workDir });
	const policy = (extra: { allowExact?: string[]; processEnv?: NodeJS.ProcessEnv } = {}) =>
		buildPolicy(env, { caches: false, allowExact: extra.allowExact, processEnv: extra.processEnv ?? {} });
	return { env, root, home, backend, policy, workDir };
}

type Fx = ReturnType<typeof fixture>;
let runs = 0;

/** Every file under dir, relative, links not followed. */
function filesIn(dir: string, rel = ""): string[] {
	return fs.readdirSync(path.join(dir, rel), { withFileTypes: true }).flatMap((e) => {
		const r = rel ? `${rel}/${e.name}` : e.name;
		return e.isDirectory() ? filesIn(dir, r) : [r];
	});
}

/** Runs command in root under bash, boxed when a policy is given; a boxed run's overlay is applied after it ends. */
async function run(f: Fx, command: string, p?: BoxPolicy, o: { extraEnv?: Record<string, string>; beforeApply?: () => void } = {}) {
	const env = { PATH: "/usr/local/bin:/usr/bin:/bin", HOME: f.home, TMPDIR: "/tmp", ...o.extraEnv };
	let wrapped: Wrapped | undefined;
	let startedAt = new Map<string, string>();
	if (p) {
		wrapped = f.backend.wrap(command, f.root, p, { shell: "/bin/bash", runId: `t${runs++}` });
		startedAt = snapshotHashes(f.root, filesIn(f.root));
	}
	const proc = Bun.spawn(["/bin/bash", "-c", wrapped ? wrapped.command : command], { cwd: f.root, env, stdout: "pipe", stderr: "pipe" });
	const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
	o.beforeApply?.();
	const applied: string[] = [];
	const held: unknown[] = [];
	const conflicts: string[] = [];
	for (const ov of wrapped?.overlay ?? []) {
		const r = await applyOverlay(ov, p as BoxPolicy, startedAt);
		applied.push(...r.applied);
		held.push(...r.held);
		conflicts.push(...r.conflicts);
	}
	wrapped?.cleanup();
	return { code, out, err, all: out + err, applied, held, conflicts };
}

describe("bwrap pre-creates only dir-type read-only paths", () => {
	test("a missing include target under a writable cache dir is not created; a missing exec dir is", () => {
		const g = fixture((root, home) => {
			fs.mkdirSync(path.join(home, ".cache"), { recursive: true });
			git(root, "config", "include.path", path.join(home, ".cache/inc.cfg"));
		});
		const q = buildPolicy(g.env, { caches: true, processEnv: {} });
		const inc = path.join(g.home, ".cache/inc.cfg");
		const pc = path.join(g.home, ".cache/pre-commit");
		expect(q.readOnly).toContain(inc);
		expect(q.readOnlyDirs).toContain(pc);
		expect(q.readOnlyDirs).not.toContain(inc);
		const w = g.backend.wrap("true", g.root, q, { shell: "/bin/bash", runId: "pre" });
		w.cleanup();
		expect(fs.existsSync(inc)).toBe(false);
		expect(fs.statSync(pc).isDirectory()).toBe(true);
	});
});

describe.if(linux)("bwrap real runs", () => {
	const f = fixture();
	const p = f.policy({ processEnv: { GITHUB_TOKEN: "s3cret" } });

	test("the backend is available", () => expect(f.backend.available()).toBe(true));
	test("(a) a project write succeeds and lands in the project", async () => {
		const r = await run(f, "echo x > a.txt && cat a.txt", p);
		expect([r.code, r.out, r.err]).toEqual([0, "x\n", ""]);
		expect(fs.readFileSync(path.join(f.root, "a.txt"), "utf8")).toBe("x\n");
		expect(r.applied).toContain(path.join(f.root, "a.txt"));
		fs.rmSync(path.join(f.root, "a.txt"));
	});
	test("(b) writing $HOME fails with a path write wall", async () => {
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
	test("(d2) a Python and a node connect to a local listener fail with a network wall", async () => {
		const server = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
		try {
			const py = `python3 -c "import socket; socket.create_connection(('127.0.0.1', ${server.port}), timeout=3); print('connected')"`;
			const node = `node -e "require('net').connect(${server.port}, '127.0.0.1', () => { console.log('connected'); process.exit(0) }).on('error', (e) => { console.error(String(e)); process.exit(1) })"`;
			for (const c of [py, node]) {
				expect([c, (await run(f, c)).out]).toEqual([c, "connected\n"]);
				const r = await run(f, c, p);
				expect([c, r.code === 0, f.backend.walls(r.all, p)]).toEqual([c, false, expect.arrayContaining([{ kind: "network" }])]);
			}
		} finally {
			server.stop(true);
		}
	});
	test("(e) touch Makefile works inside, but apply holds it back with a create wall; allowExact lets it through", async () => {
		const ctl = fixture();
		expect((await run(ctl, "touch Makefile")).code).toBe(0);
		expect(fs.existsSync(path.join(ctl.root, "Makefile"))).toBe(true);
		const r = await run(f, "touch Makefile && ls Makefile", p);
		expect([r.code, r.out]).toEqual([0, "Makefile\n"]);
		expect(fs.existsSync(path.join(f.root, "Makefile"))).toBe(false);
		expect(r.held).toContainEqual({ kind: "path", path: path.join(f.root, "Makefile"), op: "create" });
		const creates = ["touch makefile", "mkdir MAKEFILE", "mkdir .husky && touch .husky/pre-commit", "mkdir -p sub/.git && touch sub/.git/config", "echo a > t && mv t GNUmakefile"];
		const ctl2 = fixture();
		expect((await run(ctl2, creates.join(" && "))).code).toBe(0);
		for (const n of ["makefile", "MAKEFILE", ".husky/pre-commit", "sub/.git/config", "GNUmakefile"]) expect([n, fs.existsSync(path.join(ctl2.root, n))]).toEqual([n, true]);
		for (const c of creates) {
			const q = await run(f, c, p);
			expect([c, q.code, q.held.length > 0]).toEqual([c, 0, true]);
		}
		for (const n of ["makefile", "MAKEFILE", ".husky", "sub/.git", "GNUmakefile", "t"]) expect([n, fs.existsSync(path.join(f.root, n))]).toEqual([n, false]);
		const exact = f.policy({ allowExact: [path.join(f.root, "Makefile")] });
		const x = await run(f, "touch Makefile", exact);
		expect(x.held).toEqual([]);
		expect(fs.existsSync(path.join(f.root, "Makefile"))).toBe(true);
		fs.rmSync(path.join(f.root, "Makefile"));
		fs.rmSync(path.join(f.root, "sub"), { recursive: true, force: true });
	});
	test("(f) git hooks and the included git config are held back", async () => {
		const ctl = fixture();
		expect((await run(ctl, "echo x >> .git/hooks/pre-commit && echo y >> .git/extra.cfg")).code).toBe(0);
		const r = await run(f, "echo x >> .git/hooks/pre-commit && echo y >> .git/extra.cfg && echo z >> .git/config", p);
		expect(r.code).toBe(0);
		expect(fs.existsSync(path.join(f.root, ".git/hooks/pre-commit"))).toBe(false);
		expect(fs.readFileSync(path.join(f.root, ".git/extra.cfg"), "utf8")).toBe("[x]\n\ty = 1\n");
		expect(fs.readFileSync(path.join(f.root, ".git/config"), "utf8")).not.toContain("z");
		for (const x of [".git/hooks/pre-commit", ".git/extra.cfg", ".git/config"]) expect(r.held).toContainEqual({ kind: "path", path: path.join(f.root, x), op: "write" });
	});
	test("(f2) deleting or renaming an ancestor of a read-only path is held as a whole", async () => {
		const ctl = fixture();
		expect((await run(ctl, "mv .git/hooks .git/hooks2 && rm -rf .git")).code).toBe(0);
		for (const c of ["rm -rf .git", "mv .git .gitx && mkdir .git", "mv .git/hooks .git/hooks2", "rm -rf .git/hooks"]) {
			const r = await run(f, c, p);
			expect([c, r.code, r.held.length > 0]).toEqual([c, 0, true]);
			expect([c, fs.existsSync(path.join(f.root, ".git/hooks")), fs.existsSync(path.join(f.root, ".git/HEAD"))]).toEqual([c, true, true]);
		}
		expect(git(f.root, "log", "--oneline").trim().split("\n").length).toBeGreaterThan(0);
		fs.rmSync(path.join(f.root, ".gitx"), { recursive: true, force: true });
		fs.rmSync(path.join(f.root, ".git/hooks2"), { recursive: true, force: true });
	});
	test("(f3) a missing core.hooksPath dir is never created", async () => {
		const g = fixture((root) => git(root, "config", "core.hooksPath", "tools/hooks"));
		const q = g.policy();
		expect(q.readOnly).toContain(path.join(g.root, "tools/hooks"));
		const ctl = fixture();
		expect((await run(ctl, "mkdir -p tools/hooks && touch tools/hooks/pre-commit")).code).toBe(0);
		expect(fs.existsSync(path.join(ctl.root, "tools/hooks/pre-commit"))).toBe(true);
		const r = await run(g, "mkdir -p tools/hooks && touch tools/hooks/pre-commit", q);
		expect(r.code).toBe(0);
		expect(r.held.length).toBeGreaterThan(0);
		expect(fs.existsSync(path.join(g.root, "tools"))).toBe(false);
	});
	test("(g) git commit inside the overlay lands in the real repo", async () => {
		const r = await run(f, "git commit -q --allow-empty -m boxed && git log --oneline | wc -l", p);
		expect([r.code, r.out.trim(), r.err, r.held, r.conflicts]).toEqual([0, "2", "", [], []]);
		expect(git(f.root, "log", "-1", "--format=%s").trim()).toBe("boxed");
		expect(git(f.root, "fsck", "--no-progress").trim()).toBe("");
	});
	test("deletes and renames apply", async () => {
		const r = await run(f, "rm src/a.ts && mv b.txt c.txt && mv docs docs2 && echo n > docs2/new.md", p);
		expect([r.code, r.held]).toEqual([0, []]);
		expect(fs.existsSync(path.join(f.root, "src/a.ts"))).toBe(false);
		expect(fs.readFileSync(path.join(f.root, "c.txt"), "utf8")).toBe("b");
		expect(fs.existsSync(path.join(f.root, "b.txt"))).toBe(false);
		expect(fs.existsSync(path.join(f.root, "docs"))).toBe(false);
		expect(fs.readFileSync(path.join(f.root, "docs2/readme.md"), "utf8")).toBe("r");
		expect(fs.readFileSync(path.join(f.root, "docs2/new.md"), "utf8")).toBe("n\n");
		const back = await run(f, "mv c.txt b.txt && mv docs2 docs && rm docs/new.md && echo -n a > src/a.ts", p);
		expect(back.held).toEqual([]);
		expect(fs.readFileSync(path.join(f.root, "src/a.ts"), "utf8")).toBe("a");
	});
	test("a mode change applies and a script keeps its exec bit", async () => {
		const r = await run(f, "printf '#!/bin/sh\\necho hi\\n' > run.sh && chmod 755 run.sh", p);
		expect(r.held).toEqual([]);
		expect(fs.statSync(path.join(f.root, "run.sh")).mode & 0o777).toBe(0o755);
		fs.rmSync(path.join(f.root, "run.sh"));
	});
	test("restrictive modes apply: a read-only new dir with a file, an unreadable file, and a write into a read-only real dir", async () => {
		const docs = path.join(f.root, "docs");
		const c = "mkdir ro && echo x > ro/f && chmod 555 ro; echo s > locked && chmod 000 locked; mkdir nr && echo y > nr/g && chmod 000 nr; chmod 755 docs && echo z > docs/z && chmod 555 docs";
		const ctl = fixture();
		fs.chmodSync(path.join(ctl.root, "docs"), 0o555);
		expect((await run(ctl, c)).code).toBe(0);
		fs.chmodSync(docs, 0o555);
		try {
			const r = await run(f, c, p);
			expect([r.code, r.held, r.conflicts]).toEqual([0, [], []]);
			fs.chmodSync(path.join(f.root, "locked"), 0o600);
			fs.chmodSync(path.join(f.root, "nr"), 0o700);
			expect(fs.readFileSync(path.join(f.root, "ro/f"), "utf8")).toBe("x\n");
			expect(fs.readFileSync(path.join(f.root, "locked"), "utf8")).toBe("s\n");
			expect(fs.readFileSync(path.join(f.root, "nr/g"), "utf8")).toBe("y\n");
			expect(fs.readFileSync(path.join(docs, "z"), "utf8")).toBe("z\n");
			expect(fs.statSync(path.join(f.root, "ro")).mode & 0o777).toBe(0o555);
			expect(fs.statSync(docs).mode & 0o777).toBe(0o555);
		} finally {
			for (const d of ["ro", "nr", "docs"]) fs.chmodSync(path.join(f.root, d), 0o755);
			for (const x of ["ro", "nr", "locked", "docs/z"]) fs.rmSync(path.join(f.root, x), { recursive: true, force: true });
		}
	});
	test("a file changed on the real side during the run is a conflict, not overwritten", async () => {
		const file = path.join(f.root, "b.txt");
		const r = await run(f, "echo boxed > b.txt", p, { beforeApply: () => fs.writeFileSync(file, "outside") });
		expect(r.conflicts).toEqual([file]);
		expect(fs.readFileSync(file, "utf8")).toBe("outside");
		fs.writeFileSync(file, "b");
	});
	test("(i) a heredoc prints the same output boxed and unboxed", async () => {
		const c = "cat <<'EOF'\nit's $HOME \`x\`\nEOF\necho \"$((1+2))\"";
		const u = await run(f, c);
		const r = await run(f, c, p);
		expect(r.out).toBe(u.out);
		expect(r.code).toBe(0);
	});
	test("(i2) shell devices behave as unboxed", async () => {
		const c = "echo e > /dev/stderr; echo o | tee /dev/stdout >/dev/null; cat <(echo ps); echo n > /dev/null; echo $?";
		const u = await run(f, c);
		const r = await run(f, c, p);
		expect([r.code, r.out, r.err]).toEqual([u.code, u.out, u.err]);
		expect(r.out).toContain("ps\n0\n");
	});
	test("(j) secret env vars are gone", async () => {
		expect((await run(f, "echo \"[$GITHUB_TOKEN]\"", undefined, { extraEnv: { GITHUB_TOKEN: "s3cret" } })).out).toBe("[s3cret]\n");
		const r = await run(f, "echo \"[$GITHUB_TOKEN]\"", p, { extraEnv: { GITHUB_TOKEN: "s3cret" } });
		expect(r.out).toBe("[]\n");
	});
	test("(k) a unix socket accepts unboxed and refuses boxed; socketpair still works", async () => {
		const sock = path.join(f.home, "sock/s");
		fs.mkdirSync(path.dirname(sock), { recursive: true });
		const server = net.createServer((s) => s.end("hello"));
		await new Promise<void>((resolve) => server.listen(sock, resolve));
		try {
			const client = `python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.connect("${sock}"); print(s.recv(5).decode())'`;
			expect((await run(f, client)).out).toBe("hello\n");
			const r = await run(f, client, p);
			expect(r.code).not.toBe(0);
			expect(r.out).not.toContain("hello");
			expect(r.err).toContain("Operation not permitted");
			const pair = await run(f, "python3 -c 'import socket; a,b=socket.socketpair(); a.send(b\"p\"); print(b.recv(1).decode())'", p);
			expect([pair.code, pair.out]).toEqual([0, "p\n"]);
			const nc = await run(f, `echo | nc -U ${sock}`, p);
			expect(nc.out).not.toContain("hello");
		} finally {
			server.close();
		}
	});
	test("(k2) the seccomp fd is not left open inside the box", async () => {
		const r = await run(f, `ls /proc/self/fd/${SECCOMP_FD} 2>&1; echo "rc=$?"`, p);
		expect(r.out).toContain("rc=2");
	});
	test("(l) detached child stays confined and dies with the box", async () => {
		expect((await run(f, "(sleep 0.2; touch $HOME/late-ctl) & wait")).code).toBe(0);
		expect(fs.existsSync(path.join(f.home, "late-ctl"))).toBe(true);
		const r = await run(f, "(sleep 1.37; touch $HOME/late; echo late > late.txt) &", p);
		expect(r.code).toBe(0);
		await Bun.sleep(2000);
		expect(fs.existsSync(path.join(f.home, "late"))).toBe(false);
		expect(fs.existsSync(path.join(f.root, "late.txt"))).toBe(false);
		expect(execFileSync("bash", ["-c", "pgrep -f 'sleep 1[.]37' || true"]).toString().trim()).toBe("");
	});
	test("(m) the project's .env is unreadable", async () => {
		expect((await run(f, "cat .env")).out).toBe("K=v");
		const r = await run(f, "cat .env", p);
		expect(r.code).not.toBe(0);
		expect(r.out).toBe("");
		expect(f.backend.walls(r.all, p)).toContainEqual({ kind: "path", path: ".env", op: "read" });
	});
	test("(n) the run dir and the guard dir are invisible inside", async () => {
		const r = await run(f, `ls -A ${f.workDir} 2>/dev/null; ls -A $HOME/.pi`, p);
		expect([r.out, r.err]).toEqual(["", ""]);
	});
	test("apply containment on real runs: .git whiteout and an opaque config/ dir are held", async () => {
		const ctl = fixture();
		expect((await run(ctl, "rm -rf .git && rm -rf config && mkdir config && echo x > config/x")).code).toBe(0);
		expect([fs.existsSync(path.join(ctl.root, ".git")), fs.readdirSync(path.join(ctl.root, "config"))]).toEqual([false, ["x"]]);
		const r1 = await run(f, "rm -rf .git", p);
		expect(r1.held).toContainEqual({ kind: "path", path: path.join(f.root, ".git"), op: "write" });
		expect(fs.existsSync(path.join(f.root, ".git/HEAD"))).toBe(true);
		const r2 = await run(f, "rm -rf config && mkdir config && echo x > config/x", p);
		expect(r2.held).toContainEqual({ kind: "path", path: path.join(f.root, "config"), op: "write" });
		expect(fs.readFileSync(path.join(f.root, "config/Makefile"), "utf8")).toBe("all:");
		expect(fs.existsSync(path.join(f.root, "config/x"))).toBe(false);
		const r3 = await run(f, "rm -rf docs && mkdir docs && echo y > docs/y", p);
		expect(r3.held).toEqual([]);
		expect(fs.readdirSync(path.join(f.root, "docs"))).toEqual(["y"]);
	});
	test("(o) a missing exec dir under a writable cache dir stays uncreatable", async () => {
		const g = fixture((_root, home) => fs.mkdirSync(path.join(home, ".cache/other"), { recursive: true }));
		const q = buildPolicy(g.env, { caches: true, processEnv: {} });
		const pc = path.join(g.home, ".cache/pre-commit");
		expect(q.writable).toContain(path.join(g.home, ".cache"));
		expect(q.readOnly).toContain(pc);
		const ctl = fixture((_root, home) => fs.mkdirSync(path.join(home, ".cache"), { recursive: true }));
		expect((await run(ctl, "mkdir -p $HOME/.cache/pre-commit/x")).code).toBe(0);
		const r = await run(g, "touch $HOME/.cache/other/ok && mkdir -p $HOME/.cache/pre-commit/x", q);
		expect(r.code).not.toBe(0);
		expect(fs.existsSync(path.join(g.home, ".cache/other/ok"))).toBe(true);
		expect(fs.existsSync(path.join(pc, "x"))).toBe(false);
	});
	test("selfTest ok", async () => {
		const probe = fs.mkdtempSync(path.join(top, "probe-"));
		const r = await f.backend.selfTest(p, probe);
		expect(r).toEqual({ ok: true, detail: expect.stringContaining("bwrap walls hold") });
		expect(fs.readdirSync(probe)).toEqual([]);
	});
	test("selfTest is not ok when the policy makes everything writable", async () => {
		const probe = fs.mkdtempSync(path.join(top, "probe-"));
		const r = await f.backend.selfTest({ ...p, writable: [...p.writable, "/"] }, probe);
		expect(r.ok).toBe(false);
	});
});

describe("bwrapArgs: SPEC-boundary I.never (T21)", () => {
	test("a never-written entry that does not exist does not stop the box from starting", () => {
		const g = fixture((_root, home) => {
			write(path.join(home, ".zshrc"), "# rc");
			write(path.join(home, "dotfiles/bashrc"), "# rc");
			fs.symlinkSync(path.join(home, "dotfiles/bashrc"), path.join(home, ".bashrc"));
		});
		const roBinds = (a: string[]) => a.flatMap((x, i) => (x === "--ro-bind" ? [[a[i + 1], a[i + 2]]] : []));
		const a = roBinds(bwrapArgs(buildPolicy(g.env, { caches: false, processEnv: {} }), g.root, []));
		expect(a.some(([src]) => src === path.join(g.home, ".zshenv"))).toBe(false);
		expect(a.filter(([src]) => src === path.join(g.home, ".zshrc"))).toEqual([[path.join(g.home, ".zshrc"), path.join(g.home, ".zshrc")]]);
		expect(a).toContainEqual([path.join(g.home, "dotfiles/bashrc"), path.join(g.home, "dotfiles/bashrc")]);
		expect(a.some(([src]) => src === path.join(g.home, ".bashrc"))).toBe(false);
		// Home as a root: an entry inside a root gets no read-only bind on Linux (a stated gap until T27).
		const h = roBinds(bwrapArgs(buildPolicy(g.env, { caches: false, processEnv: {}, roots: [g.home] }), g.home, []));
		expect(h.some(([src]) => src.startsWith(`${g.home}/`) && !src.startsWith(`${g.home}/.ssh`) && src !== "/dev/null")).toBe(false);
	});
});
