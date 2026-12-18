import { afterAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { withStoreLock } from "../src/checkpoint/lock.ts";
import { CheckpointStore, hashRoot } from "../src/checkpoint/store.ts";

const tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-ckpt-")));
afterAll(() => fs.rmSync(tmp, { recursive: true, force: true }));
let n = 0;
const fresh = (name: string) => {
	const d = path.join(tmp, `${name}-${n++}`);
	fs.mkdirSync(d, { recursive: true });
	return d;
};
/** A store in a temp base, with a temp home that is not an ancestor of any project root. */
function setup(opts: ConstructorParameters<typeof CheckpointStore>[1] = {}) {
	const base = fresh("base");
	const home = fresh("home");
	return { base, home, store: new CheckpointStore(base, { home, ...opts }) };
}
function project(files: Record<string, string> = { "a.txt": "one\n" }): string {
	const root = fresh("proj");
	for (const [rel, text] of Object.entries(files)) {
		fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
		fs.writeFileSync(path.join(root, rel), text);
	}
	return root;
}
const read = (...p: string[]) => fs.readFileSync(path.join(...p), "utf8");
/** git against a store's repo, with its own identity and no user or system config (hosts may have neither). */
const storeGit = (base: string, args: string[], input?: string, index?: string) =>
	execFileSync("git", args, {
		input,
		encoding: "utf8",
		env: {
			...process.env,
			GIT_AUTHOR_NAME: "t",
			GIT_AUTHOR_EMAIL: "t@t",
			GIT_COMMITTER_NAME: "t",
			GIT_COMMITTER_EMAIL: "t@t",
			GIT_CONFIG_GLOBAL: "/dev/null",
			GIT_CONFIG_NOSYSTEM: "1",
			GIT_DIR: path.join(base, "store"),
			...(index ? { GIT_INDEX_FILE: index } : {}),
		},
	}).trim();
async function snap(store: CheckpointStore, roots: string[], label = "test") {
	const r = await store.snapshot(roots, label);
	if (!r.ok) throw new Error(`snapshot failed: ${r.why} ${r.detail ?? ""}`);
	return r;
}
function treeHash(dir: string): string {
	const h = createHash("sha256");
	const walk = (d: string) => {
		for (const e of fs.readdirSync(d, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
			const p = path.join(d, e.name);
			h.update(path.relative(dir, p));
			if (e.isDirectory()) walk(p);
			else if (e.isSymbolicLink()) h.update(fs.readlinkSync(p));
			else h.update(fs.readFileSync(p));
		}
	};
	walk(dir);
	return h.digest("hex");
}

describe("snapshot and restore", () => {
	test("restore by id brings an edited file and a deleted file back", async () => {
		const { store } = setup();
		const root = project({ "a.txt": "one\n", "sub/b.txt": "bee\n" });
		const first = await snap(store, [root], "before run");
		expect(first.checkpoints).toHaveLength(1);
		const ck = first.checkpoints[0];
		expect(ck).toMatchObject({ root, label: "before run", files: 2 });
		expect(ck.id).toMatch(/^[0-9a-f]{40}$/);
		fs.writeFileSync(path.join(root, "a.txt"), "changed\n");
		fs.rmSync(path.join(root, "sub"), { recursive: true });
		const res = await store.restore(root, ck.id);
		expect(res.restored.sort()).toEqual(["a.txt", "sub/b.txt"]);
		expect(read(root, "a.txt")).toBe("one\n");
		expect(read(root, "sub/b.txt")).toBe("bee\n");
	});

	test("excluded files are not captured: node_modules and .env", async () => {
		const { store } = setup();
		const root = project({ "a.txt": "x", "node_modules/x/index.js": "m", ".env": "SECRET=1", ".env.local": "S=2", "app.log": "l", "keep.txt": "k" });
		const [ck] = (await snap(store, [root])).checkpoints;
		expect(ck.files).toBe(2);
		expect(await store.fileAt(root, ck.id, "node_modules/x/index.js")).toBeUndefined();
		expect(await store.fileAt(root, ck.id, ".env")).toBeUndefined();
		expect(await store.fileAt(root, ck.id, "keep.txt")).toMatch(/^[0-9a-f]{40}$/);
	});

	test("the project's own .pi/pi-guard.json is neither stored nor put back by a restore", async () => {
		const { store } = setup();
		const root = project({ "a.txt": "one\n", ".pi/pi-guard.json": '{"rules":[]}\n', "sub/.pi/pi-guard.json": "{}\n" });
		const [ck] = (await snap(store, [root])).checkpoints;
		expect(ck.files).toBe(1);
		expect(await store.fileAt(root, ck.id, ".pi/pi-guard.json")).toBeUndefined();
		expect(await store.fileAt(root, ck.id, "sub/.pi/pi-guard.json")).toBeUndefined();
		fs.writeFileSync(path.join(root, "a.txt"), "two\n");
		fs.writeFileSync(path.join(root, ".pi/pi-guard.json"), '{"rules":["npm install"]}\n');
		const res = await store.restore(root, ck.id);
		expect(res.restored).toEqual(["a.txt"]);
		expect(read(root, "a.txt")).toBe("one\n");
		expect(read(root, ".pi/pi-guard.json")).toBe('{"rules":["npm install"]}\n');
	});

	test("a checkpoint made before the guard file was left out: diff hides it, restore never writes it, a per-file restore refuses it", async () => {
		const { base, store } = setup();
		const root = project({ "a.txt": "one\n" });
		const [ck] = (await snap(store, [root])).checkpoints;
		// Build the older checkpoint by hand: ck's tree plus .pi/pi-guard.json, as stores made before the exclusion hold it.
		const index = path.join(fresh("idx"), "index");
		const blob = storeGit(base, ["hash-object", "-w", "--stdin"], '{"rules":["old"]}\n');
		storeGit(base, ["read-tree", ck.id], undefined, index);
		storeGit(base, ["update-index", "--add", "--cacheinfo", `100644,${blob},.pi/pi-guard.json`], undefined, index);
		const tree = storeGit(base, ["write-tree"], undefined, index);
		const old = storeGit(base, ["commit-tree", tree, "-p", ck.id, "-F", "-"], `old\n\n${new Date().toISOString()}\nfiles: 2\nadded: 1\nremoved: 0\n`);
		storeGit(base, ["update-ref", `refs/pi-guard/${hashRoot(root)}`, old]);
		fs.mkdirSync(path.join(root, ".pi"));
		fs.writeFileSync(path.join(root, ".pi/pi-guard.json"), '{"rules":["new"]}\n');
		fs.writeFileSync(path.join(root, "a.txt"), "two\n");
		const diff = await store.diff(root, old);
		expect(diff).toContain("a.txt");
		expect(diff).not.toContain("pi-guard.json");
		await expect(store.restore(root, old, ".pi/pi-guard.json")).rejects.toThrow("pi-guard's own rules file");
		expect((await store.restore(root, old)).restored).toEqual(["a.txt"]);
		expect(read(root, ".pi/pi-guard.json")).toBe('{"rules":["new"]}\n');
	});

	test("diff hides an old checkpoint's guard file without passing every other changed path on argv", async () => {
		const { base, store } = setup({ budgetMs: 120_000 });
		// 6,000 changed paths of ~200 bytes: well past macOS's 1 MiB ARG_MAX if each went on git's argv.
		const files = Object.fromEntries(Array.from({ length: 6000 }, (_, i) => [`d${i % 40}/${"x".repeat(190)}-${i}.txt`, "one\n"]));
		const root = project(files);
		const [ck] = (await snap(store, [root])).checkpoints;
		const index = path.join(fresh("idx"), "index");
		const blob = storeGit(base, ["hash-object", "-w", "--stdin"], '{"rules":["old"]}\n');
		storeGit(base, ["read-tree", ck.id], undefined, index);
		storeGit(base, ["update-index", "--add", "--cacheinfo", `100644,${blob},sub/.pi/pi-guard.json`], undefined, index);
		const tree = storeGit(base, ["write-tree"], undefined, index);
		const old = storeGit(base, ["commit-tree", tree, "-p", ck.id, "-F", "-"], `old\n\n${new Date().toISOString()}\nfiles: 6001\nadded: 1\nremoved: 0\n`);
		storeGit(base, ["update-ref", `refs/pi-guard/${hashRoot(root)}`, old]);
		for (const rel of Object.keys(files)) fs.writeFileSync(path.join(root, rel), "two\n");
		const diff = await store.diff(root, old);
		expect(diff).toContain(`${"x".repeat(190)}-5999.txt`);
		expect(diff).toContain("6000 files changed");
		expect(diff).not.toContain("pi-guard.json");
	}, 120_000);

	test.if(process.platform === "darwin")("on macOS the guard file is left out whatever its case", async () => {
		const { store } = setup();
		const root = project({ "a.txt": "one\n", ".PI/Pi-Guard.json": "{}\n" });
		const [ck] = (await snap(store, [root])).checkpoints;
		expect(ck.files).toBe(1);
		expect(await store.fileAt(root, ck.id, ".PI/Pi-Guard.json")).toBeUndefined();
	});

	test("the root .gitignore is honored", async () => {
		const { store } = setup();
		const root = project({ ".gitignore": "secret-dir/\n*.tmp\n", "secret-dir/s": "s", "x.tmp": "t", "ok.txt": "o" });
		const [ck] = (await snap(store, [root])).checkpoints;
		expect(await store.fileAt(root, ck.id, "secret-dir/s")).toBeUndefined();
		expect(await store.fileAt(root, ck.id, "x.tmp")).toBeUndefined();
		expect(await store.fileAt(root, ck.id, "ok.txt")).toBeDefined();
	});

	test("a second snapshot with no change returns no checkpoints", async () => {
		const { store } = setup();
		const root = project();
		await snap(store, [root]);
		const again = await snap(store, [root]);
		expect(again.checkpoints).toEqual([]);
		expect(await store.list(root)).toHaveLength(1);
		fs.writeFileSync(path.join(root, "a.txt"), "two\n");
		expect((await snap(store, [root])).checkpoints).toHaveLength(1);
	});

	test("files over maxFileMb are skipped, also when they grew after being stored", async () => {
		const { store } = setup({ maxFileMb: 1 });
		const root = project({ "small.txt": "s" });
		fs.writeFileSync(path.join(root, "big.bin"), Buffer.alloc(1.5 * 1024 * 1024, 1));
		const [ck] = (await snap(store, [root])).checkpoints;
		expect(await store.fileAt(root, ck.id, "big.bin")).toBeUndefined();
		expect(await store.fileAt(root, ck.id, "small.txt")).toBeDefined();
		fs.writeFileSync(path.join(root, "small.txt"), Buffer.alloc(1.5 * 1024 * 1024, 2));
		const [next] = (await snap(store, [root])).checkpoints;
		expect(await store.fileAt(root, next.id, "small.txt")).toBeUndefined();
		expect(await store.fileAt(root, ck.id, "small.txt")).toBeDefined();
	});

	test("a non-git folder works and a git project's own .git stays byte-identical", async () => {
		const { store } = setup();
		const plain = project({ "a.txt": "plain" });
		expect((await snap(store, [plain])).checkpoints).toHaveLength(1);
		const repo = project({ "a.txt": "repo" });
		execFileSync("git", ["init", "-q"], { cwd: repo });
		execFileSync("git", ["add", "."], { cwd: repo });
		execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"], { cwd: repo });
		fs.writeFileSync(path.join(repo, "b.txt"), "untracked");
		const before = treeHash(path.join(repo, ".git"));
		const [ck] = (await snap(store, [repo])).checkpoints;
		fs.writeFileSync(path.join(repo, "a.txt"), "edited");
		await store.restore(repo, ck.id);
		await store.diff(repo, ck.id);
		expect(read(repo, "a.txt")).toBe("repo");
		expect(treeHash(path.join(repo, ".git"))).toBe(before);
		expect(await store.fileAt(repo, ck.id, ".git/HEAD")).toBeUndefined();
	});
});

describe("limits", () => {
	test("root = home, an ancestor of home, or / gives too-broad", async () => {
		const { store, home } = setup();
		for (const r of [home, path.dirname(home), "/"]) {
			const res = await store.snapshot([r], "x");
			expect(res).toMatchObject({ ok: false, why: "too-broad" });
		}
	});

	test("maxFiles: 5 with 6 files gives too-many-files", async () => {
		const { store } = setup({ maxFiles: 5 });
		const root = project(Object.fromEntries([1, 2, 3, 4, 5, 6].map((i) => [`f${i}.txt`, String(i)])));
		expect(await store.snapshot([root], "x")).toMatchObject({ ok: false, why: "too-many-files" });
		expect(await store.list(root)).toEqual([]);
	});

	test("budgetMs: 0 gives too-slow and stores nothing for any root", async () => {
		const { store } = setup({ budgetMs: 0 });
		const a = project();
		const b = project({ "b.txt": "b" });
		expect(await store.snapshot([a, b], "x")).toMatchObject({ ok: false, why: "too-slow" });
		expect(await store.list(a)).toEqual([]);
		expect(await store.list(b)).toEqual([]);
	});

	test("all roots or none: one broad root leaves the others unstored", async () => {
		const { store, home } = setup();
		const a = project();
		expect(await store.snapshot([a, home], "x")).toMatchObject({ ok: false, why: "too-broad" });
		expect(await store.list(a)).toEqual([]);
	});

	test("21 snapshots keep 20; the dropped id is gone and a kept id stays valid", async () => {
		const { store } = setup();
		const root = project();
		const ids: string[] = [];
		for (let i = 0; i < 21; i++) {
			fs.writeFileSync(path.join(root, "a.txt"), `v${i}\n`);
			ids.push((await snap(store, [root], `s${i}`)).checkpoints[0].id);
		}
		const list = await store.list(root);
		expect(list).toHaveLength(20);
		expect(list.map((c) => c.id)).toEqual(ids.slice(1).reverse());
		expect(list[0].label).toBe("s20");
		await expect(store.restore(root, ids[0])).rejects.toThrow();
		await store.restore(root, ids[1]);
		expect(read(root, "a.txt")).toBe("v1\n");
	});

	test("prune after a pruned checkpoint really deletes its objects", async () => {
		const { store, base } = setup({ maxSnapshots: 2 });
		const root = project();
		const ids: string[] = [];
		for (let i = 0; i < 3; i++) {
			fs.writeFileSync(path.join(root, "a.txt"), `v${i}\n`);
			ids.push((await snap(store, [root])).checkpoints[0].id);
		}
		await store.prune();
		const probe = () => {
			try {
				execFileSync("git", ["--git-dir", path.join(base, "store"), "cat-file", "-e", ids[0]], { stdio: "pipe" });
				return true;
			} catch {
				return false;
			}
		};
		expect(probe()).toBe(false);
		expect((await store.list(root)).map((c) => c.id)).toEqual([ids[2], ids[1]]);
	});

	test("an id stays valid after newer snapshots", async () => {
		const { store } = setup();
		const root = project();
		const [first] = (await snap(store, [root])).checkpoints;
		for (let i = 0; i < 3; i++) {
			fs.writeFileSync(path.join(root, "a.txt"), `n${i}`);
			await snap(store, [root]);
		}
		expect((await store.list(root)).map((c) => c.id)).toContain(first.id);
		expect(await store.fileAt(root, first.id, "a.txt")).toBeDefined();
		await store.restore(root, first.id);
		expect(read(root, "a.txt")).toBe("one\n");
	});

	test("restore with a file restores only that file", async () => {
		const { store } = setup();
		const root = project({ "a.txt": "A", "b.txt": "B" });
		const [ck] = (await snap(store, [root])).checkpoints;
		fs.writeFileSync(path.join(root, "a.txt"), "A2");
		fs.writeFileSync(path.join(root, "b.txt"), "B2");
		const res = await store.restore(root, ck.id, "a.txt");
		expect(res.restored).toEqual(["a.txt"]);
		expect(read(root, "a.txt")).toBe("A");
		expect(read(root, "b.txt")).toBe("B2");
		await expect(store.restore(root, ck.id, "../escape")).rejects.toThrow();
		await expect(store.restore(root, ck.id, "nope.txt")).rejects.toThrow();
	});

	test("restore takes a pre-rollback checkpoint first, so the rollback can be undone", async () => {
		const { store } = setup();
		const root = project({ "a.txt": "A" });
		const [ck] = (await snap(store, [root])).checkpoints;
		fs.writeFileSync(path.join(root, "a.txt"), "later work");
		await store.restore(root, ck.id);
		const list = await store.list(root);
		expect(list).toHaveLength(2);
		expect(list[0].label).toStartWith("pre-rollback");
		await store.restore(root, list[0].id);
		expect(read(root, "a.txt")).toBe("later work");
	});

	test("diff shows what a restore would change", async () => {
		const { store } = setup();
		const root = project({ "a.txt": "A\n" });
		const [ck] = (await snap(store, [root])).checkpoints;
		fs.writeFileSync(path.join(root, "a.txt"), "B\n");
		const d = await store.diff(root, ck.id);
		expect(d).toContain("a.txt");
		expect(d).toContain("-B");
		expect(d).toContain("+A");
		expect(d).toContain("diff --git now/a.txt rollback/a.txt");
		expect(d).toContain("--- now/a.txt\n+++ rollback/a.txt");
		expect(read(root, "a.txt")).toBe("B\n");
	});

	test("two roots (project and worktree) both get checkpoints", async () => {
		const { store } = setup();
		const root = project({ "a.txt": "main" });
		execFileSync("git", ["init", "-q"], { cwd: root });
		execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "i", "--allow-empty"], { cwd: root });
		const wt = path.join(fresh("wt"), "tree");
		execFileSync("git", ["worktree", "add", "-q", wt, "-b", "side"], { cwd: root });
		fs.writeFileSync(path.join(wt, "w.txt"), "wt");
		const res = await snap(store, [root, wt], "two");
		expect(res.checkpoints.map((c) => c.root).sort()).toEqual([root, wt].sort());
		expect(await store.fileAt(wt, (await store.list(wt))[0].id, ".git")).toBeUndefined();
		expect(await store.list(root)).toHaveLength(1);
		expect(await store.list(wt)).toHaveLength(1);
	});
});

describe("isolation from the user's git", () => {
	test("a user-level gitconfig hook never runs", async () => {
		const { store, home, base } = setup();
		const marker = path.join(home, "marker");
		const hooks = path.join(home, "hooks");
		fs.mkdirSync(hooks);
		for (const name of ["reference-transaction", "post-checkout", "pre-auto-gc", "post-index-change"]) {
			fs.writeFileSync(path.join(hooks, name), `#!/bin/sh\necho ${name} >> ${marker}\nexit 0\n`, { mode: 0o755 });
		}
		const fsmon = path.join(home, "fsmon.sh");
		fs.writeFileSync(fsmon, `#!/bin/sh\necho fsmonitor >> ${marker}\nexit 0\n`, { mode: 0o755 });
		const gitconfig = path.join(home, ".gitconfig");
		fs.writeFileSync(gitconfig, `[core]\n\thooksPath = ${hooks}\n\tfsmonitor = ${fsmon}\n`);
		const saved = { c: process.env.GIT_CONFIG_GLOBAL, h: process.env.HOME };
		process.env.GIT_CONFIG_GLOBAL = gitconfig;
		process.env.HOME = home;
		try {
			// The trap is live: a plain git call in this environment runs the hooks.
			const probe = project();
			execFileSync("git", ["init", "-q"], { cwd: probe });
			execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "i"], { cwd: probe, stdio: "ignore" });
			execFileSync("git", ["status"], { cwd: probe, stdio: "ignore" });
			expect(fs.existsSync(marker)).toBe(true);
			fs.rmSync(marker);
			const root = project({ "a.txt": "x" });
			const [ck] = (await snap(store, [root])).checkpoints;
			fs.writeFileSync(path.join(root, "a.txt"), "y");
			await store.restore(root, ck.id);
			await store.diff(root, ck.id);
			await store.prune();
			expect(fs.existsSync(marker)).toBe(false);
			expect(fs.existsSync(path.join(base, "store"))).toBe(true);
		} finally {
			process.env.GIT_CONFIG_GLOBAL = saved.c;
			process.env.HOME = saved.h;
		}
	});
});

describe("locking", () => {
	test("concurrent snapshots serialize and both succeed", async () => {
		const { store } = setup();
		const root = project();
		const [a, b] = await Promise.all([store.snapshot([root], "a"), store.snapshot([root], "b")]);
		expect(a.ok && b.ok).toBe(true);
		expect(await store.list(root)).toHaveLength(1);
	});

	test("a child process snapshotting the same root while the parent does both succeed", async () => {
		const { store, base, home } = setup();
		const root = project();
		const child = Bun.spawn([process.execPath, path.join(import.meta.dir, "fixtures", "checkpoint-child.ts"), "snap", base, root, home], { stdout: "pipe", stderr: "inherit" });
		const mine = await store.snapshot([root], "parent");
		const out = JSON.parse(await new Response(child.stdout).text());
		expect(await child.exited).toBe(0);
		expect(mine.ok).toBe(true);
		expect(out.ok).toBe(true);
		expect(await store.list(root)).toHaveLength(1);
	});

	async function holdInChild(base: string, ms: number) {
		const child = Bun.spawn([process.execPath, path.join(import.meta.dir, "fixtures", "checkpoint-child.ts"), "hold", base, String(ms)], { stdout: "pipe", stderr: "inherit" });
		const reader = child.stdout.getReader();
		const { value } = await reader.read();
		expect(new TextDecoder().decode(value)).toContain("held");
		return child;
	}

	test("a snapshot waits for a lock held by another process, then succeeds", async () => {
		const { store, base } = setup();
		const root = project();
		const child = await holdInChild(base, 700);
		const t = performance.now();
		const r = await store.snapshot([root], "waits");
		expect(r.ok).toBe(true);
		expect(performance.now() - t).toBeGreaterThan(400);
		await child.exited;
	});

	test("dead holder releases lock: a SIGKILLed holder frees it within 1 s", async () => {
		const { base } = setup();
		const child = await holdInChild(base, 60_000);
		child.kill("SIGKILL");
		await child.exited;
		const t = performance.now();
		await withStoreLock(base, ["store"], async () => {}, 1000);
		expect(performance.now() - t).toBeLessThan(1000);
	});

	test("a held lock times out as locked", async () => {
		const { store, base } = setup();
		const root = project();
		// nested in the same async context: re-entrant, no self-deadlock
		await withStoreLock(base, ["store"], async () => {
			await withStoreLock(base, ["store"], async () => {}, 150);
		});
		const holder = await holdInChild(base, 1500);
		const t = performance.now();
		const r = await new CheckpointStore(base, { home: fresh("h"), lockTimeoutMs: 200 }).snapshot([root], "x");
		expect(r).toMatchObject({ ok: false, why: "locked" });
		expect(performance.now() - t).toBeLessThan(1200);
		await holder.exited;
		expect((await store.snapshot([root], "later")).ok).toBe(true);
	});

	test("restore and overlay apply on the same root never overlap", async () => {
		const { store, base } = setup();
		const root = project();
		const [ck] = (await snap(store, [root])).checkpoints;
		const key = hashRoot(root);
		const events: string[] = [];
		const apply = withStoreLock(base, ["store", key], async () => {
			events.push("apply-start");
			await new Promise((r) => setTimeout(r, 200));
			events.push("apply-end");
		});
		await new Promise((r) => setTimeout(r, 20));
		fs.writeFileSync(path.join(root, "a.txt"), "x");
		const restore = store.restore(root, ck.id).then(() => events.push("restore-done"));
		await Promise.all([apply, restore]);
		expect(events).toEqual(["apply-start", "apply-end", "restore-done"]);
		expect(read(root, "a.txt")).toBe("one\n");
	});

	test("restore and prune wait for a running snapshot (shared store key)", async () => {
		const { store, base } = setup();
		const root = project();
		const [ck] = (await snap(store, [root])).checkpoints;
		let release!: () => void;
		const gate = new Promise<void>((r) => (release = r));
		const events: string[] = [];
		const running = withStoreLock(base, ["store"], async () => {
			events.push("snapshot-start");
			await gate;
			events.push("snapshot-end");
		});
		await new Promise((r) => setTimeout(r, 30));
		const restore = store.restore(root, ck.id).then(() => events.push("restore"));
		const prune = store.prune().then(() => events.push("prune"));
		await new Promise((r) => setTimeout(r, 300));
		expect(events).toEqual(["snapshot-start"]);
		release();
		await Promise.all([running, restore, prune]);
		expect(events.slice(0, 2)).toEqual(["snapshot-start", "snapshot-end"]);
		expect(events.sort()).toEqual(["prune", "restore", "snapshot-end", "snapshot-start"]);
	});
});

describe("fix round 1", () => {
	test("stale .lock files left by a killed git do not break the next snapshot", async () => {
		const { store, base } = setup();
		const root = project();
		await snap(store, [root]);
		const hash = hashRoot(root);
		fs.writeFileSync(path.join(base, "indexes", `${hash}.lock`), "");
		fs.mkdirSync(path.join(base, "store", "refs", "pi-guard"), { recursive: true });
		fs.writeFileSync(path.join(base, "store", "refs", "pi-guard", `${hash}.lock`), "");
		fs.writeFileSync(path.join(root, "a.txt"), "changed\n");
		const r = await snap(store, [root]);
		expect(r.checkpoints).toHaveLength(1);
		expect(fs.existsSync(path.join(base, "indexes", `${hash}.lock`))).toBe(false);
	});

	function nestedRepo(root: string, commit: boolean) {
		const sub = path.join(root, "sub");
		fs.mkdirSync(sub, { recursive: true });
		fs.writeFileSync(path.join(sub, "inner.txt"), "inner");
		execFileSync("git", ["init", "-q"], { cwd: sub });
		if (commit) {
			execFileSync("git", ["add", "."], { cwd: sub });
			execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "i"], { cwd: sub });
		}
	}

	for (const commit of [true, false]) {
		test(`a ${commit ? "committed" : "uncommitted"} nested repo is listed in nested, and the rest is stored`, async () => {
			const { store } = setup();
			const root = project({ "a.txt": "outer" });
			nestedRepo(root, commit);
			const r = await snap(store, [root]);
			expect(r.nested).toEqual(["sub"]);
			expect(await store.fileAt(root, r.checkpoints[0].id, "a.txt")).toBeDefined();
			expect(await store.fileAt(root, r.checkpoints[0].id, "sub/inner.txt")).toBeUndefined();
			expect(await store.nested(root)).toEqual(["sub"]);
			expect((await snap(store, [root])).nested).toEqual(["sub"]);
		});
	}

	test("a project with no nested repo reports an empty nested list", async () => {
		const { store } = setup();
		expect((await snap(store, [project()])).nested).toEqual([]);
	});

	test("the budget starts once the lock is held: lock wait does not count", async () => {
		const { store, base } = setup({ budgetMs: 1500 });
		const root = project();
		const child = Bun.spawn([process.execPath, path.join(import.meta.dir, "fixtures", "checkpoint-child.ts"), "hold", base, "2000"], { stdout: "pipe", stderr: "inherit" });
		await child.stdout.getReader().read();
		const r = await store.snapshot([root], "waited");
		expect(r.ok).toBe(true);
		expect(r.ms).toBeGreaterThan(1500);
		await child.exited;
	});

	const node = Bun.which("node");
	test.skipIf(!node)(`under node the lock and a snapshot work (node ${node ? "found" : "not on PATH, skipped"})`, async () => {
		const { base, home } = setup();
		const root = project();
		const run = () => Bun.spawnSync([node as string, path.join(import.meta.dir, "fixtures", "checkpoint-node.ts"), base, root, home], { stdout: "pipe", stderr: "pipe" });
		const res = run();
		const err = res.stderr.toString();
		expect(res.exitCode, err).toBe(0);
		expect(JSON.parse(res.stdout.toString())).toMatchObject({ locked: true, ok: true, checkpoints: 1 });
		expect(err).not.toContain("ExperimentalWarning");
	});
});


describe("warm-up options (spec 2026-12-11 checkpoint warm-up)", () => {
	test("budgetMs: Infinity never reports too-slow, whatever the store's budget", async () => {
		const { store } = setup({ budgetMs: 0 });
		const r = await store.snapshot([project()], "x", { budgetMs: Number.POSITIVE_INFINITY });
		expect(r.ok).toBe(true);
	});

	test("the store reports its budget", () => {
		expect(setup({ budgetMs: 1234 }).store.budgetMs).toBe(1234);
		expect(setup().store.budgetMs).toBe(2000);
	});

	test("a label function is read when the checkpoint is committed", async () => {
		const { store } = setup();
		const root = project();
		let label = "before";
		const p = store.snapshot([root], () => label);
		label = "warm-up: make";
		expect(await p).toMatchObject({ ok: true });
		expect((await store.list(root))[0].label).toBe("warm-up: make");
	});

	test("an aborted snapshot commits nothing, and the next one succeeds", async () => {
		const { store } = setup();
		const root = project();
		const ac = new AbortController();
		ac.abort();
		expect(await store.snapshot([root], "x", { signal: ac.signal })).toMatchObject({ ok: false, why: "too-slow", detail: "cap" });
		expect(await store.list(root)).toHaveLength(0);
		expect((await store.snapshot([root], "y")).ok).toBe(true);
	});

	test("a snapshot killed during git add leaves the store usable", async () => {
		const { store } = setup();
		const files: Record<string, string> = {};
		for (let i = 0; i < 3000; i++) files[`d${i % 30}/f${i}.txt`] = `${"x".repeat(2000)}${i}\n`;
		const root = project(files);
		const ac = new AbortController();
		const p = store.snapshot([root], "killed", { signal: ac.signal });
		setTimeout(() => ac.abort(), 30);
		expect(await p).toMatchObject({ ok: false });
		expect(await store.list(root)).toHaveLength(0);
		// No budget: this checks the store after a kill, not the speed of a 3000-file first snapshot under load.
		const next = await store.snapshot([root], "next", { budgetMs: Number.POSITIVE_INFINITY });
		expect(next).toMatchObject({ ok: true });
		expect((await store.list(root))[0].files).toBe(3000);
	});
});

describe("dry run (T21 box cost)", () => {
	const objects = (base: string) => {
		const dir = path.join(base, "store", "objects");
		let n = 0;
		for (const d of fs.existsSync(dir) ? fs.readdirSync(dir) : []) if (/^[0-9a-f]{2}$/u.test(d)) n += fs.readdirSync(path.join(dir, d)).length;
		return n;
	};
	test("a dry-run snapshot reports a changed root and leaves the checkpoint list as it was", async () => {
		const { store } = setup();
		const root = project();
		await snap(store, [root]);
		const clean = await store.snapshot([root], "cost", { dryRun: true });
		expect(clean).toMatchObject({ ok: true, checkpoints: [], changed: [] });
		fs.writeFileSync(path.join(root, "a.txt"), "two\n");
		const r = await store.snapshot([root], "cost", { dryRun: true });
		expect(r).toMatchObject({ ok: true, checkpoints: [], changed: [root] });
		expect(await store.list(root)).toHaveLength(1);
		expect((await snap(store, [root])).checkpoints).toHaveLength(1);
		expect(await store.list(root)).toHaveLength(2);
	});

	test("a dry-run snapshot with lockTimeoutMs 0 returns locked while another holds the lock", async () => {
		const { store, base } = setup();
		const root = project();
		await snap(store, [root]);
		let release!: () => void;
		const gate = new Promise<void>((r) => (release = r));
		let held!: () => void;
		const taken = new Promise<void>((r) => (held = r));
		// Held in its own async chain: a call from inside the holder's callback would be re-entrant and skip the lock.
		const holder = withStoreLock(base, ["store"], async () => {
			held();
			await gate;
		});
		await taken;
		// The store's own wait is 10 s, past the test's timeout: "locked" here is the 0 override.
		expect(await store.snapshot([root], "cost", { dryRun: true, lockTimeoutMs: 0 })).toMatchObject({ ok: false, why: "locked" });
		release();
		await holder;
		expect(await store.snapshot([root], "cost", { dryRun: true, lockTimeoutMs: 0 })).toMatchObject({ ok: true });
	});

	test("a dry run never writes the real exclude file or index", async () => {
		const { store, base } = setup({ maxFileMb: 0.001 });
		const root = project({ "a.txt": "one\n", ".gitignore": "ignored/\n" });
		await snap(store, [root]);
		const hash = hashRoot(root);
		const index = path.join(base, "indexes", hash);
		const exclude = path.join(base, "indexes", `${hash}.exclude`);
		const before = { index: fs.readFileSync(index), exclude: read(exclude), im: fs.statSync(index).mtimeMs, em: fs.statSync(exclude).mtimeMs };
		// Over the size cap: a real stage() would append it to the exclude file and drop it from the index.
		fs.writeFileSync(path.join(root, "big.bin"), "x".repeat(4096));
		fs.writeFileSync(path.join(root, "a.txt"), "two\n");
		const r = await store.snapshot([root], "cost", { dryRun: true });
		expect(r).toMatchObject({ ok: true, changed: [root] });
		expect(fs.readFileSync(index).equals(before.index)).toBe(true);
		expect(read(exclude)).toBe(before.exclude);
		expect(fs.statSync(index).mtimeMs).toBe(before.im);
		expect(fs.statSync(exclude).mtimeMs).toBe(before.em);
	});

	test("a dry run over maxFiles reports too-many-files and hashes nothing", async () => {
		const { store: seed, base, home } = setup();
		const files: Record<string, string> = {};
		for (let i = 0; i < 20; i++) files[`f${i}.txt`] = `unique dry ${i} ${Math.random()}\n`;
		const root = project(files);
		// A warm root (G6: a cold one is skipped before listing), then a store with maxFiles 5 on the same base.
		await snap(seed, [root]);
		for (let i = 0; i < 20; i++) fs.writeFileSync(path.join(root, `f${i}.txt`), `changed dry ${i} ${Math.random()}\n`);
		const store = new CheckpointStore(base, { home, maxFiles: 5 });
		const indexes = path.join(base, "indexes");
		const exclude = path.join(indexes, `${hashRoot(root)}.exclude`);
		const before = { objects: objects(base), exclude: read(exclude) };
		expect(await store.snapshot([root], "cost", { dryRun: true })).toMatchObject({ ok: false, why: "too-many-files" });
		expect(objects(base)).toBe(before.objects);
		expect(await store.list(root)).toHaveLength(1);
		// A real stage() rewrites the root's exclude file before it lists; the dry run writes only its own, and removes it.
		expect(read(exclude)).toBe(before.exclude);
		expect(fs.readdirSync(indexes).filter((f) => f.includes(".dry"))).toEqual([]);
		expect(fs.readdirSync(base).filter((f) => f.includes("dry"))).toEqual([]);
	});

	test("a dry run starts from a copy of the real index, stat data included", async () => {
		const { store, base } = setup();
		const files: Record<string, string> = {};
		for (let i = 0; i < 200; i++) files[`d${i % 10}/f${i}.txt`] = `${i}\n`;
		const root = project(files);
		await snap(store, [root]);
		fs.writeFileSync(path.join(root, "d0/f0.txt"), "edited\n");
		const real = path.join(base, "indexes", hashRoot(root));
		const debug = (index: string) => storeGit(base, ["--work-tree", root, "ls-files", "--debug"], undefined, index);
		const seen: { copy: string; same: boolean }[] = [];
		const r = await store.snapshot([root], "cost", {
			dryRun: true,
			onDryIndex: (copy) => seen.push({ copy, same: debug(copy) === debug(real) && debug(real).includes("mtime:") }),
		});
		expect(r).toMatchObject({ ok: true, changed: [root] });
		expect(seen).toHaveLength(1);
		expect(seen[0].copy).not.toBe(real);
		expect(seen[0].same).toBe(true);
	});

	test("G6: a root with no checkpoint yet is skipped as cold-root, before any git add", async () => {
		const { store, base } = setup();
		const warm = project();
		await snap(store, [warm]);
		const cold = project({ "c.txt": `cold ${Math.random()}\n` });
		const before = objects(base);
		let copied = 0;
		expect(await store.snapshot([cold], "cost", { dryRun: true, onDryIndex: () => void copied++ })).toMatchObject({ ok: false, why: "cold-root" });
		expect(copied).toBe(0);
		expect(objects(base)).toBe(before);
		expect(await store.list(cold)).toHaveLength(0);
	});

	test("G6: a warm dry run with changed files writes no object into the shared store", async () => {
		const { store, base } = setup();
		const root = project();
		await snap(store, [root]);
		fs.writeFileSync(path.join(root, "a.txt"), `changed ${Math.random()}\n`);
		fs.writeFileSync(path.join(root, "new.txt"), `new ${Math.random()}\n`);
		const before = objects(base);
		expect(await store.snapshot([root], "cost", { dryRun: true })).toMatchObject({ ok: true, changed: [root] });
		expect(objects(base)).toBe(before);
		expect(fs.readdirSync(base).filter((f) => f.includes("dry"))).toEqual([]);
		// The next real snapshot still stores the change.
		expect((await snap(store, [root])).checkpoints).toHaveLength(1);
	});

	test("G6: two dry runs on one root, the second inside the first's unlocked part, keep their own copies", async () => {
		const { store, base } = setup();
		const root = project();
		await snap(store, [root]);
		fs.writeFileSync(path.join(root, "a.txt"), "two\n");
		const copies: string[] = [];
		let inner: unknown;
		let copyKept: boolean | undefined;
		const outer = await store.snapshot([root], "cost", {
			dryRun: true,
			// The inner run happens inside the outer's budget: a generous one, so load cannot turn this into too-slow.
			budgetMs: 60_000,
			onDryIndex: (c) => void copies.push(c),
			onDryUnlocked: async () => {
				inner = await store.snapshot([root], "cost", { dryRun: true, onDryIndex: (c) => void copies.push(c) });
				copyKept = fs.existsSync(copies[0]);
			},
		});
		expect(outer).toMatchObject({ ok: true, changed: [root] });
		expect(inner).toMatchObject({ ok: true, changed: [root] });
		expect(copies).toHaveLength(2);
		expect(copies[0]).not.toBe(copies[1]);
		expect(copyKept).toBe(true);
		for (const c of copies) expect(c.startsWith(path.join(base, "indexes") + path.sep)).toBe(false);
	});

	test("G6: a real snapshot (its stale-lock sweep) during a dry run leaves the dry run's files alone", async () => {
		const { store, base, home } = setup();
		const root = project();
		const other = project({ "o.txt": "o\n" });
		await snap(store, [root]);
		fs.writeFileSync(path.join(root, "a.txt"), "two\n");
		const copies: string[] = [];
		let kept: boolean | undefined;
		const r = await store.snapshot([root], "cost", {
			dryRun: true,
			budgetMs: 60_000,
			onDryIndex: (c) => {
				copies.push(c);
				// A lock file a killed or running git would hold: the sweep below must not reach it.
				fs.writeFileSync(`${c}.lock`, "");
			},
			onDryUnlocked: async () => {
				const second = new CheckpointStore(base, { home });
				expect((await second.snapshot([other], "real")).ok).toBe(true);
				kept = fs.existsSync(copies[0]) && fs.existsSync(`${copies[0]}.lock`);
				fs.rmSync(`${copies[0]}.lock`, { force: true });
			},
		});
		expect(kept).toBe(true);
		expect(r).toMatchObject({ ok: true, changed: [root] });
	});

	test("G6: a slow git is killed at the dry run's budget", async () => {
		const { store } = setup();
		const root = project();
		await snap(store, [root]);
		fs.writeFileSync(path.join(root, "a.txt"), "two\n");
		const bin = fresh("bin");
		const realGit = execFileSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).trim();
		// git add sleeps; exec, so the killed process is the sleeper itself.
		fs.writeFileSync(path.join(bin, "git"), `#!/bin/sh\nfor a in "$@"; do [ "$a" = add ] && { : > '${bin}/used'; exec sleep 30; }; done\nexec '${realGit}' "$@"\n`, { mode: 0o755 });
		const PATH = process.env.PATH;
		process.env.PATH = `${bin}:${PATH}`;
		try {
			const t = performance.now();
			const r = await store.snapshot([root], "cost", { dryRun: true, budgetMs: 1500 });
			expect(r).toMatchObject({ ok: false, why: "too-slow", detail: "budget" });
			expect(performance.now() - t).toBeLessThan(5000);
			expect(fs.existsSync(path.join(bin, "used"))).toBe(true);
		} finally {
			process.env.PATH = PATH;
		}
	}, 40_000);

	test("G6: a real snapshot removes a crashed dry run's old temp dir, never a live one", async () => {
		const { store, base } = setup();
		const root = project();
		await snap(store, [root]);
		const old = path.join(base, "dry-crashed");
		const live = path.join(base, "dry-live");
		for (const d of [old, live]) fs.mkdirSync(path.join(d, "objects"), { recursive: true });
		const past = new Date(Date.now() - 3_600_000);
		fs.utimesSync(old, past, past);
		fs.writeFileSync(path.join(root, "a.txt"), "two\n");
		await snap(store, [root]);
		expect(fs.existsSync(old)).toBe(false);
		expect(fs.existsSync(live)).toBe(true);
	});
});
