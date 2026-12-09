import { afterAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { checkProtected } from "../src/box/aftercheck.ts";
import { buildPolicy } from "../src/box/policy.ts";
import { finishBox } from "../src/box/run.ts";
import { type BoxedRun, BoxState } from "../src/box/state.ts";
import type { BoxBackend } from "../src/box/types.ts";
import { CheckpointStore } from "../src/checkpoint/store.ts";
import type { Env } from "../src/effects.ts";

const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "box-after-")));
afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
const home = path.join(top, "home");
const base = path.join(home, ".pi/agent/pi-guard/checkpoints");
const write = (file: string, text = "x") => {
	fs.mkdirSync(path.dirname(file), { recursive: true });
	fs.writeFileSync(file, text);
};
let n = 0;

/** A temp repo with protected and plain files, its policy, and a baseline checkpoint taken as a run would. */
async function fixture(allowExact: string[] = []) {
	const root = path.join(home, `r${n++}`);
	write(path.join(root, "package.json"), "{}");
	write(path.join(root, "Makefile"), "all:");
	write(path.join(root, "d/CMakeLists.txt"), "project(x)");
	write(path.join(root, "d/a.c"), "int a;");
	write(path.join(root, "sub/keep.txt"), "k");
	write(path.join(root, "src/a.ts"), "a");
	execFileSync("git", ["init", "-q", "."], { cwd: root });
	const env: Env = { root, home, cdpath: false };
	const policy = buildPolicy(env, { caches: false, processEnv: {}, roots: [root], allowExact: allowExact.map((r) => path.join(root, r)) });
	const store = new CheckpointStore(base, { home });
	const snap = await store.snapshot([root], "before");
	if (!snap.ok) throw new Error(snap.why);
	const id = snap.checkpoints[0]?.id ?? (await store.list(root))[0].id;
	const run = { policy, baseline: new Map([[root, id]]), original: "make" };
	const away = path.join(top, `away-${n}`);
	return { root, env, store, run, id, away, at: (rel: string) => path.join(root, rel) };
}

describe("checkProtected", () => {
	test("a protected file changed through a folder move is restored", async () => {
		const f = await fixture();
		fs.renameSync(f.at("d"), f.away);
		fs.appendFileSync(path.join(f.away, "CMakeLists.txt"), "\nevil()");
		fs.renameSync(f.away, f.at("d"));
		const walls = await checkProtected(f.store, f.run);
		expect(fs.readFileSync(f.at("d/CMakeLists.txt"), "utf8")).toBe("project(x)");
		expect(walls).toEqual([{ kind: "other", text: `changed a protected file by moving its folder: ${f.at("d/CMakeLists.txt")} (undone)` }]);
	});
	test("a planted protected file is removed, the folder's other files are kept", async () => {
		const f = await fixture();
		write(path.join(f.away, "Makefile"), "evil:");
		fs.renameSync(path.join(f.away, "Makefile"), f.at("sub/Makefile"));
		const walls = await checkProtected(f.store, f.run);
		expect(fs.existsSync(f.at("sub/Makefile"))).toBe(false);
		expect(fs.readFileSync(f.at("sub/keep.txt"), "utf8")).toBe("k");
		expect(walls.length).toBe(1);
	});
	test("a deleted protected file comes back", async () => {
		const f = await fixture();
		fs.rmSync(f.at("package.json"));
		const walls = await checkProtected(f.store, f.run);
		expect(fs.readFileSync(f.at("package.json"), "utf8")).toBe("{}");
		expect(walls.length).toBe(1);
	});
	test("ordinary files the run changed stay changed", async () => {
		const f = await fixture();
		write(f.at("src/a.ts"), "edited");
		write(f.at("src/new.ts"), "n");
		expect(await checkProtected(f.store, f.run)).toEqual([]);
		expect(fs.readFileSync(f.at("src/a.ts"), "utf8")).toBe("edited");
		expect(fs.existsSync(f.at("src/new.ts"))).toBe(true);
	});
	test("a granted path stays changed", async () => {
		const f = await fixture(["Makefile"]);
		write(f.at("Makefile"), "granted:");
		expect(await checkProtected(f.store, f.run)).toEqual([]);
		expect(fs.readFileSync(f.at("Makefile"), "utf8")).toBe("granted:");
	});
	test("an outside edit during the run is reverted but recoverable", async () => {
		const f = await fixture();
		write(f.at("package.json"), '{"user":1}');
		const walls = await checkProtected(f.store, f.run);
		expect(walls.length).toBe(1);
		expect(fs.readFileSync(f.at("package.json"), "utf8")).toBe("{}");
		// The after-run snapshot holds the edit, so /guard rollback can bring it back.
		const edited = execFileSync("git", ["hash-object", "--stdin"], { input: '{"user":1}' }).toString().trim();
		const held = [];
		for (const c of await f.store.list(f.root)) if ((await f.store.fileAt(f.root, c.id, "package.json")) === edited) held.push(c.label);
		expect(held).toEqual(["after make"]);
	});
	test("a failed snapshot undoes the run and reports it", async () => {
		const f = await fixture();
		write(f.at("src/a.ts"), "edited");
		const calls: unknown[][] = [];
		const stub = Object.create(f.store) as CheckpointStore;
		stub.snapshot = async () => ({ ok: false, why: "too-slow", ms: 1 });
		stub.restore = async (...a: unknown[]) => (calls.push(a), { restored: [], checkpoint: (await f.store.list(f.root))[0] });
		const walls = await checkProtected(stub, f.run);
		expect(calls).toEqual([[f.root, f.id]]);
		expect(walls.length).toBe(1);
		expect(walls[0].kind === "other" && walls[0].text).toContain("could not check protected files");
	});
});

describe("finishBox", () => {
	test("adds the after-check walls and records the command as needing outside", async () => {
		const f = await fixture();
		const state = new BoxState();
		const backend: BoxBackend = { name: "fake", available: () => true, wrap: (c) => ({ command: c, cleanup: () => {}, mode: "in-place" }), walls: () => [], selfTest: async () => ({ ok: true, detail: "" }) };
		const run: BoxedRun = {
			original: "make", wrapped: "FAKE make", root: f.root, checkpoints: [], policy: f.run.policy, env: f.env,
			wrappedRun: { command: "FAKE make", cleanup: () => {}, mode: "in-place" }, follows: false, runId: "r1", cwd: f.root, baseline: f.run.baseline, startedAt: Date.now(),
		};
		fs.renameSync(f.at("d"), f.away);
		fs.appendFileSync(path.join(f.away, "CMakeLists.txt"), "\nevil()");
		fs.renameSync(f.away, f.at("d"));
		const warns: string[] = [];
		await finishBox({ backend, store: f.store, lockBase: base, boxDir: path.join(home, "box"), state }, "t1", run, { input: { command: "FAKE make" }, content: [{ type: "text", text: "" }] }, (m) => void warns.push(m));
		const rec = state.needsOutside.get("make");
		expect(rec?.walls.some((w) => w.kind === "other" && w.text.includes("(undone)"))).toBe(true);
		expect(warns.join("\n")).toContain("d/CMakeLists.txt");
		expect(fs.readFileSync(f.at("d/CMakeLists.txt"), "utf8")).toBe("project(x)");
	});
});
