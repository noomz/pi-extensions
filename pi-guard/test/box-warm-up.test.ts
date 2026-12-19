/** Spec 2026-12-11 checkpoint warm-up: a too-slow first checkpoint gets its card at the budget and finishes in the background. */
import { afterAll, describe, expect, spyOn, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Decision } from "../src/decide.ts";
import { LockTimeout, withStoreLock } from "../src/checkpoint/lock.ts";
import { CheckpointStore, type SnapResult } from "../src/checkpoint/store.ts";
import { startBox } from "../src/box/run.ts";
import { BoxState } from "../src/box/state.ts";
import type { BoxBackend } from "../src/box/types.ts";
import type { Env } from "../src/effects.ts";

const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "box-warm-")));
afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
const home = path.join(top, "home");
let n = 0;
function repo(): string {
	const r = path.join(home, `r${n++}`);
	fs.mkdirSync(r, { recursive: true });
	fs.writeFileSync(path.join(r, "x"), "x");
	execFileSync("git", ["init", "-q", "."], { cwd: r });
	return r;
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const fake: BoxBackend = {
	name: "fake",
	available: () => true,
	wrap: (command) => ({ command, cleanup: () => {}, mode: "in-place" }),
	walls: () => [],
	selfTest: async () => ({ ok: true, detail: "" }),
};
function deps(o: { budgetMs?: number; warmCapMs?: number } = {}) {
	const base = path.join(home, `ckpt-${n++}`);
	const state = new BoxState();
	state.enabled = true;
	state.ready = Promise.resolve(true);
	const store = new CheckpointStore(base, { home, budgetMs: o.budgetMs ?? 150 });
	return { backend: fake, store, lockBase: base, boxDir: path.join(base, "box"), state, ...(o.warmCapMs ? { warmCapMs: o.warmCapMs } : {}) };
}
/** T22: only Seatbelt waits for a warm-up (Gemini review of P1.2, finding 11), and a Seatbelt box needs its scratch volume. */
function seatDeps(o: { budgetMs?: number; warmCapMs?: number } = {}) {
	const dp = deps(o);
	const w = path.join(top, `scratch-${n++}`);
	fs.mkdirSync(w, { recursive: true });
	dp.state.scratch = { mount: w, dev: fs.statSync(w).dev, writable: w, tmp: w, cache: w, bin: w };
	return { ...dp, backend: { ...fake, name: "seatbelt" as const } };
}
const d = { decision: "allow", stage: "rules" } as unknown as Decision;
const envOf = (root: string): Env => ({ root, home, cdpath: false });
const args = (root: string, id: string, command = "make") => ({ d, command, cwd: root, env: envOf(root), toolCallId: id, follows: false, roots: [root] });
/** The store's snapshot, slowed down by ms before it starts. */
function slow(store: CheckpointStore, ms: number) {
	const real = store.snapshot.bind(store);
	return spyOn(store, "snapshot").mockImplementation(async (roots, label, opts) => {
		await sleep(ms);
		return real(roots, label, opts);
	});
}

describe("a too-slow first checkpoint", () => {
	test("gets its card at the budget while the snapshot keeps the lock and finishes", async () => {
		const dp = deps();
		const root = repo();
		const spy = slow(dp.store, 400);
		try {
			const t0 = performance.now();
			const r = await startBox(dp, args(root, "w1", "make all"));
			expect(performance.now() - t0).toBeLessThan(300);
			expect(r.ok).toBe(false);
			if (!r.ok) expect(r.why).toContain("still being made");
			const warming = dp.state.warming;
			expect(warming?.roots).toEqual([root]);
			// Nobody else may take the store lock while the background snapshot runs.
			await expect(withStoreLock(dp.lockBase, ["store"], async () => "got", 100)).rejects.toBeInstanceOf(LockTimeout);
			await warming?.done;
			expect(dp.state.warming).toBeUndefined();
			const [c] = await dp.store.list(root);
			expect(c.label).toBe("warm-up: make all");
			expect(await withStoreLock(dp.lockBase, ["store"], async () => "got", 1000)).toBe("got");
		} finally {
			spy.mockRestore();
		}
		// Warm now: the next call is boxed.
		const next = await startBox(dp, args(root, "w2"));
		expect(next.ok).toBe(true);
	});

	test("T22, Open question 11: a call during the warm-up waits for it, then takes its own checkpoint and is boxed", async () => {
		const dp = seatDeps();
		const spy = slow(dp.store, 600);
		await startBox(dp, args(repo(), "w3"));
		// Only the warm-up is slow: it already holds the slowed snapshot.
		spy.mockRestore();
		const t0 = performance.now();
		const r = await startBox(dp, args(repo(), "w4"));
		expect(performance.now() - t0).toBeGreaterThan(250);
		expect(r.ok).toBe(true);
		expect(dp.state.warming).toBeUndefined();
	});

	test("Gemini review of P1.2, finding 11: with bwrap a call during the warm-up fails at once, as at aeb7e07 (Linux unchanged)", async () => {
		const dp = { ...deps(), backend: { ...fake, name: "bwrap" as const } };
		const spy = slow(dp.store, 600);
		try {
			await startBox(dp, args(repo(), "wb1"));
			const t0 = performance.now();
			const r = await startBox(dp, args(repo(), "wb2"));
			expect(performance.now() - t0).toBeLessThan(150);
			expect(r.ok).toBe(false);
			if (!r.ok) expect(r.why).toContain("still being made");
			await dp.state.warming?.done;
		} finally {
			spy.mockRestore();
		}
	});

	test("Gemini review of P1.2, finding 8: Esc ends the wait for the warm-up, and a session that started meanwhile gets no checkpoint", async () => {
		const dp = seatDeps();
		const spy = slow(dp.store, 800);
		try {
			await startBox(dp, args(repo(), "wa1"));
			const ac = new AbortController();
			setTimeout(() => ac.abort(), 50);
			const t0 = performance.now();
			const r = await startBox(dp, { ...args(repo(), "wa2"), signal: ac.signal });
			expect(performance.now() - t0).toBeLessThan(400);
			expect(r.ok).toBe(false);
			if (!r.ok) expect(r.why).toContain("stopped");
			await dp.state.warming?.done;
		} finally {
			spy.mockRestore();
		}
		const dr = seatDeps();
		const spy2 = slow(dr.store, 800);
		try {
			await startBox(dr, args(repo(), "wr1"));
			setTimeout(() => dr.state.reset(), 50);
			const r = await startBox(dr, args(repo(), "wr2"));
			expect(r.ok).toBe(false);
			if (!r.ok) expect(r.why).toContain("new session");
			expect(dr.state.boxedRoots.size).toBe(0);
		} finally {
			spy2.mockRestore();
		}
	});

	test("T22, Open question 11: a call during the warm-up waits at most the cap, then fails closed", async () => {
		const dp = seatDeps({ warmCapMs: 200 });
		const spy = slow(dp.store, 600);
		try {
			await startBox(dp, args(repo(), "w5"));
			const t0 = performance.now();
			const r = await startBox(dp, args(repo(), "w6"));
			const waited = performance.now() - t0;
			expect(waited).toBeGreaterThan(150);
			expect(waited).toBeLessThan(500);
			expect(r.ok).toBe(false);
			if (!r.ok) expect(r.why).toContain("still being made");
			expect(spy).toHaveBeenCalledTimes(1);
			await dp.state.warming?.done;
		} finally {
			spy.mockRestore();
		}
	});

	test("a snapshot past its budget only while committing is the call's checkpoint, not a warm-up (review 23)", async () => {
		const dp = deps();
		const root = repo();
		const real = dp.store.snapshot.bind(dp.store);
		const spy = spyOn(dp.store, "snapshot").mockImplementation(async (roots, label, opts) => {
			const r = await real(roots, label, opts);
			// The label was read at commit time; the budget runs out after it, before the snapshot returns.
			await sleep(300);
			return r;
		});
		try {
			const r = await startBox(dp, args(root, "w8", "make lbl"));
			expect(r.ok).toBe(true);
			expect(dp.state.warming).toBeUndefined();
			expect((await dp.store.list(root))[0].label).toBe("make lbl");
		} finally {
			spy.mockRestore();
		}
	});

	test("a snapshot that fits the budget is not a warm-up", async () => {
		const dp = deps({ budgetMs: 5000 });
		const root = repo();
		const r = await startBox(dp, args(root, "w5"));
		expect(r.ok).toBe(true);
		expect(dp.state.warming).toBeUndefined();
		expect((await dp.store.list(root))[0].label).toBe("make");
	});

	test("the warm-up is stopped at its cap", async () => {
		const dp = deps({ warmCapMs: 150 });
		const root = repo();
		let signal: AbortSignal | undefined;
		const spy = spyOn(dp.store, "snapshot").mockImplementation(async (_roots, _label, opts): Promise<SnapResult> => {
			signal = opts?.signal;
			await new Promise((r) => opts?.signal?.addEventListener("abort", r, { once: true }));
			return { ok: false, why: "too-slow", ms: 0, detail: "cap" };
		});
		try {
			const t0 = performance.now();
			expect((await startBox(dp, args(root, "w6"))).ok).toBe(false);
			await dp.state.warming?.done;
			expect(performance.now() - t0).toBeLessThan(1000);
			expect(signal?.aborted).toBe(true);
			expect(dp.state.warming).toBeUndefined();
		} finally {
			spy.mockRestore();
		}
	});

	test("a session reset stops the warm-up", async () => {
		const dp = deps({ warmCapMs: 60_000 });
		const root = repo();
		let signal: AbortSignal | undefined;
		const spy = spyOn(dp.store, "snapshot").mockImplementation(async (_roots, _label, opts): Promise<SnapResult> => {
			signal = opts?.signal;
			await new Promise((r) => opts?.signal?.addEventListener("abort", r, { once: true }));
			return { ok: false, why: "too-slow", ms: 0, detail: "cap" };
		});
		try {
			await startBox(dp, args(root, "w7"));
			const done = dp.state.warming?.done;
			dp.state.reset();
			expect(signal?.aborted).toBe(true);
			await done;
		} finally {
			spy.mockRestore();
		}
	});

	test("a follower in the same batch whose checkpoint is too slow is still aborted", async () => {
		const dp = deps();
		const root = repo();
		dp.state.inflight.add("lead");
		const r = await startBox(dp, args(root, "f1"));
		expect(r.ok).toBe(true);
		const spy = slow(dp.store, 300);
		try {
			await dp.state.finished("lead");
			if (r.ok) expect(r.run.aborted).toContain("still being made");
			await dp.state.warming?.done;
		} finally {
			spy.mockRestore();
		}
	});
});
