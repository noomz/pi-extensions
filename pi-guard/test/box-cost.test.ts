/**
 * SPEC-boundary T21: the cost of a box start and a checkpoint check for a call that ran on the host. The probe never
 * builds a policy (buildPolicy is sync fs work on pi's event loop), takes no lock it has to wait for, and skips when a
 * boxed run is in flight.
 */
import { afterAll, describe, expect, spyOn, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as policyModule from "../src/box/policy.ts";
import { measureBoxCost } from "../src/box/cost.ts";
import { type BoxDeps, startBox } from "../src/box/run.ts";
import { BoxState } from "../src/box/state.ts";
import type { BoxBackend, BoxPolicy } from "../src/box/types.ts";
import { withStoreLock } from "../src/checkpoint/lock.ts";
import { CheckpointStore } from "../src/checkpoint/store.ts";
import type { Env } from "../src/effects.ts";
import { parseCommand } from "../src/parse.ts";

const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-cost-")));
afterAll(() => fs.rmSync(home, { recursive: true, force: true }));
const repo = path.join(home, "proj");
fs.mkdirSync(repo, { recursive: true });
fs.writeFileSync(path.join(repo, "a.txt"), "a\n");
execFileSync("git", ["init", "-q", "."], { cwd: repo });
/** A folder in no repo. */
const umb = path.join(home, "umb");
fs.mkdirSync(umb, { recursive: true });

/** The self-test's policy stands in: the probe is given one and must not build its own. */
const POLICY: BoxPolicy = { home, roots: [], project: [], writable: [], shared: [], readOnly: [], never: [], checkpointRoots: [], allowExact: [], hidden: [], hiddenPatterns: [], ipcHidden: [], stripEnv: [], network: "none" };
const envOf = (root: string): Env => ({ root, home, cdpath: false });
const cmds = (command: string, env: Env) => parseCommand(command, env.root, env).commands;

let n = 0;
function depsOf(name: BoxBackend["name"] = "seatbelt"): BoxDeps & { wrapped: string[] } {
	const base = path.join(home, `ck-${n++}`);
	const wrapped: string[] = [];
	const backend: BoxBackend = {
		name,
		available: () => true,
		wrap: (command) => (wrapped.push(command), { command: `BOXED ${command}`, cleanup: () => {}, mode: "in-place" }),
		walls: () => [],
		selfTest: async () => ({ ok: true, detail: "fake" }),
		watch: async () => ({ stop() {}, collect: async () => [] }),
	};
	return { backend, store: new CheckpointStore(base, { home }), lockBase: base, boxDir: path.join(home, `box-${n}`), state: new BoxState(), wrapped };
}
const ran = async () => ({ code: 0 });

describe("measureBoxCost", () => {
	test("measureBoxCost times start and checkpoint with an injected run, and never calls buildPolicy", async () => {
		const deps = depsOf();
		const env = envOf(repo);
		expect((await deps.store.snapshot([repo], "first")).ok).toBe(true);
		const spy = spyOn(policyModule, "buildPolicy");
		try {
			const runs: string[] = [];
			const c = await measureBoxCost(deps, env, cmds("cat a.txt", env), { policy: POLICY, run: async (cmd) => (runs.push(cmd), { code: 0 }) });
			expect(c).toMatchObject({ policy: "self-test", changed: 0 });
			const cost = c as Record<string, unknown>;
			for (const k of ["watchMs", "startMs", "checkpointMs"]) expect(cost[k]).toBeGreaterThanOrEqual(0);
			expect(deps.wrapped).toEqual(["true"]);
			expect(runs).toEqual(["BOXED true"]);
			expect(spy).toHaveBeenCalledTimes(0);
			expect(deps.state.probe).toBeUndefined();
			expect(await deps.store.list(repo)).toHaveLength(1);
			// Control: the spy does see a call made from another module (a boxed run builds its policy).
			const box = depsOf("fake");
			box.state.enabled = true;
			box.state.ready = Promise.resolve(true);
			const s = await startBox(box, { d: {} as never, command: "true", cwd: umb, env: envOf(umb), toolCallId: "ctl", follows: false, roots: [] });
			expect(s.ok).toBe(true);
			expect(spy).toHaveBeenCalledTimes(1);
			if (s.ok) s.run.wrappedRun.cleanup();
		} finally {
			spy.mockRestore();
		}
	});

	test("a changed tree counts its root", async () => {
		const deps = depsOf();
		const env = envOf(repo);
		expect((await deps.store.snapshot([repo], "first")).ok).toBe(true);
		fs.writeFileSync(path.join(repo, "a.txt"), "changed\n");
		expect(await measureBoxCost(deps, env, cmds("cat a.txt", env), { policy: POLICY, run: ran })).toMatchObject({ changed: 1 });
		expect(await deps.store.list(repo)).toHaveLength(1);
	});

	test("no root, no checkpoint", async () => {
		const deps = depsOf();
		const env = envOf(umb);
		expect(await measureBoxCost(deps, env, cmds(`touch ${path.join(umb, "f")}`, env), { policy: POLICY, run: ran })).toEqual({ skipped: "no-root" });
		expect(deps.wrapped).toEqual([]);
	});

	test("not seatbelt", async () => {
		const deps = depsOf("bwrap");
		const env = envOf(repo);
		expect(await measureBoxCost(deps, env, cmds("cat a.txt", env), { policy: POLICY, run: ran })).toEqual({ skipped: "not-seatbelt" });
		expect(deps.wrapped).toEqual([]);
	});

	test("busy: a boxed run in flight, a call in flight, or another probe", async () => {
		const env = envOf(repo);
		const a = depsOf();
		a.state.boxed.set("b", {} as never);
		expect(await measureBoxCost(a, env, cmds("cat a.txt", env), { policy: POLICY, run: ran })).toEqual({ skipped: "busy" });
		const b = depsOf();
		b.state.inflight.add("i");
		expect(await measureBoxCost(b, env, cmds("cat a.txt", env), { policy: POLICY, run: ran })).toEqual({ skipped: "busy" });
		const c = depsOf();
		const other = new AbortController();
		c.state.probe = other;
		expect(await measureBoxCost(c, env, cmds("cat a.txt", env), { policy: POLICY, run: ran })).toEqual({ skipped: "busy" });
		expect(c.state.probe).toBe(other);
		for (const d of [a, b, c]) expect(d.wrapped).toEqual([]);
	});

	test("locked: another holder of the checkpoint lock makes it skip at once, before any box start", async () => {
		const deps = depsOf();
		const env = envOf(repo);
		let release!: () => void;
		const gate = new Promise<void>((r) => (release = r));
		let held!: () => void;
		const taken = new Promise<void>((r) => (held = r));
		const holder = withStoreLock(deps.lockBase, ["store"], async () => {
			held();
			await gate;
		});
		await taken;
		// The store's own wait is 10 s, past the test's timeout: the probe never waits for the lock.
		expect(await measureBoxCost(deps, env, cmds("cat a.txt", env), { policy: POLICY, run: ran })).toEqual({ skipped: "locked" });
		expect(deps.wrapped).toEqual([]);
		release();
		await holder;
	});

	test("a boxed run that starts aborts the probe: it skips as aborted", async () => {
		const deps = depsOf();
		const env = envOf(repo);
		// A warm root: a cold one is skipped before the box start (Gemini review G6).
		expect((await deps.store.snapshot([repo], "first")).ok).toBe(true);
		let started!: () => void;
		const inRun = new Promise<void>((r) => (started = r));
		const p = measureBoxCost(deps, env, cmds("cat a.txt", env), { policy: POLICY, run: () => (started(), new Promise(() => {})) });
		await inRun;
		expect(deps.state.probe).toBeDefined();
		deps.state.probe?.abort();
		expect(await p).toEqual({ skipped: "aborted" });
		expect(deps.state.probe).toBeUndefined();
	});

	test("aborted while the watch starts: the watch is stopped once it is ready", async () => {
		const deps = depsOf();
		const env = envOf(repo);
		// A warm root: a cold one is skipped before the box start (Gemini review G6).
		expect((await deps.store.snapshot([repo], "first")).ok).toBe(true);
		let ready!: (w: { stop(): void; collect(): Promise<never[]> }) => void;
		let asked!: () => void;
		const watching = new Promise<void>((r) => (asked = r));
		deps.backend = { ...(deps.backend as BoxBackend), watch: () => (asked(), new Promise((r) => (ready = r))) };
		const p = measureBoxCost(deps, env, cmds("cat a.txt", env), { policy: POLICY, run: ran });
		await watching;
		deps.state.probe?.abort();
		expect(await p).toEqual({ skipped: "aborted" });
		let stops = 0;
		ready({ stop: () => void stops++, collect: async () => [] });
		await new Promise((r) => setTimeout(r, 10));
		expect(stops).toBe(1);
		expect(deps.wrapped).toEqual([]);
	});

	test("startBox aborts a running probe first and times its own buildPolicy (policyMs)", async () => {
		const box = depsOf("fake");
		box.state.enabled = true;
		box.state.ready = Promise.resolve(true);
		const probe = new AbortController();
		box.state.probe = probe;
		const s = await startBox(box, { d: {} as never, command: "true", cwd: umb, env: envOf(umb), toolCallId: "pm", follows: false, roots: [] });
		expect(probe.signal.aborted).toBe(true);
		expect(s.ok).toBe(true);
		if (s.ok) {
			expect(s.run.policyMs).toBeGreaterThanOrEqual(0);
			s.run.wrappedRun.cleanup();
		}
	});

	test("G10: a box start that exits non-zero is start-failed, one that times out is too-slow; neither logs a startMs", async () => {
		const env = envOf(repo);
		const failed = depsOf();
		expect((await failed.store.snapshot([repo], "first")).ok).toBe(true);
		expect(await measureBoxCost(failed, env, cmds("cat a.txt", env), { policy: POLICY, run: async () => ({ code: 65 }) })).toEqual({ skipped: "start-failed" });
		const slow = depsOf();
		expect((await slow.store.snapshot([repo], "first")).ok).toBe(true);
		expect(await measureBoxCost(slow, env, cmds("cat a.txt", env), { policy: POLICY, run: async () => ({ code: null, timedOut: true }) })).toEqual({ skipped: "too-slow" });
		expect(slow.state.probe).toBeUndefined();
	});

	test("G10: an abort mid-run kills the real box-start child, and the profile is cleaned up only after it is gone", async () => {
		const deps = depsOf();
		const env = envOf(repo);
		expect((await deps.store.snapshot([repo], "first")).ok).toBe(true);
		const pidFile = path.join(home, `pid-${n}`);
		let aliveAtCleanup: boolean | undefined;
		const alive = (pid: number) => {
			try {
				process.kill(pid, 0);
				return true;
			} catch {
				return false;
			}
		};
		deps.backend = {
			...(deps.backend as BoxBackend),
			wrap: () => ({ command: `echo $$ > '${pidFile}'; exec sleep 30`, cleanup: () => void (aliveAtCleanup = alive(Number(fs.readFileSync(pidFile, "utf8")))), mode: "in-place" }),
		};
		const p = measureBoxCost(deps, env, cmds("cat a.txt", env), { policy: POLICY });
		for (let i = 0; i < 200 && !fs.existsSync(pidFile); i++) await Bun.sleep(10);
		await Bun.sleep(20);
		const pid = Number(fs.readFileSync(pidFile, "utf8"));
		expect(alive(pid)).toBe(true);
		deps.state.probe?.abort();
		expect(await p).toEqual({ skipped: "aborted" });
		for (let i = 0; i < 200 && aliveAtCleanup === undefined; i++) await Bun.sleep(10);
		expect(aliveAtCleanup).toBe(false);
		expect(alive(pid)).toBe(false);
	});

	test("Gemini review 2, G2-7: an abort kills the box start's own children too, not only its shell", async () => {
		const deps = depsOf();
		const env = envOf(repo);
		expect((await deps.store.snapshot([repo], "first")).ok).toBe(true);
		const pidFile = path.join(home, `kid-${n}`);
		let aliveAtCleanup: boolean | undefined;
		const alive = (pid: number) => {
			try {
				process.kill(pid, 0);
				return true;
			} catch {
				return false;
			}
		};
		// No exec: sleep is a child of the shell, as sandbox-exec is in a real box start. Its output goes elsewhere, so the
		// shell's pipes close when the shell dies even if the child lives on.
		deps.backend = {
			...(deps.backend as BoxBackend),
			wrap: () => ({ command: `sleep 30 >/dev/null 2>&1 & echo $! > '${pidFile}'; wait`, cleanup: () => void (aliveAtCleanup = alive(Number(fs.readFileSync(pidFile, "utf8")))), mode: "in-place" }),
		};
		const p = measureBoxCost(deps, env, cmds("cat a.txt", env), { policy: POLICY });
		for (let i = 0; i < 200 && !fs.existsSync(pidFile); i++) await Bun.sleep(10);
		await Bun.sleep(20);
		const pid = Number(fs.readFileSync(pidFile, "utf8"));
		expect(alive(pid)).toBe(true);
		deps.state.probe?.abort();
		try {
			expect(await p).toEqual({ skipped: "aborted" });
			for (let i = 0; i < 200 && aliveAtCleanup === undefined; i++) await Bun.sleep(10);
			expect(aliveAtCleanup).toBe(false);
			expect(alive(pid)).toBe(false);
		} finally {
			if (alive(pid)) process.kill(pid, "SIGKILL");
		}
	});
});
