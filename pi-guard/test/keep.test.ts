/**
 * SPEC-decidable V21 (I.grant): kept answers are written in one step once the call has run, or not at all, and a taint
 * clear never erases a secret read observed after the card that gave it.
 */
import { describe, expect, test } from "bun:test";
import { commitKeeps, type Keep } from "../src/keep.ts";
import type { RunStatus } from "../src/log.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { parseCommand } from "../src/parse.ts";
import type { Env } from "../src/effects.ts";

const ENV = { home: "/home/u", root: "/home/u/proj" } as unknown as Env;

/** A store of strings with keeps that write into it, one of which may fail. */
function fixture(n: number, failAt?: number) {
	const store: string[] = [];
	const calls: string[] = [];
	const keeps: Keep[] = Array.from({ length: n }, (_, i) => ({
		what: `k${i}`,
		write: () => {
			calls.push(`k${i}`);
			if (i === failAt) return { ok: false, reason: "disk full" };
			store.push(`k${i}`);
			return { ok: true, undo: () => void store.splice(store.indexOf(`k${i}`), 1) };
		},
	}));
	return { store, calls, keeps };
}

describe("commitKeeps (V21)", () => {
	for (const status of ["not-run", "aborted"] as RunStatus[]) {
		test(`a call that ended ${status} writes nothing and never calls a write`, () => {
			const f = fixture(3);
			expect(commitKeeps(status, f.keeps)).toEqual({ written: [] });
			expect(f.calls).toEqual([]);
			expect(f.store).toEqual([]);
		});
	}

	test("a call that ran writes every kept answer, in order", () => {
		const f = fixture(3);
		expect(commitKeeps("ran", f.keeps)).toEqual({ written: ["k0", "k1", "k2"] });
		expect(f.store).toEqual(["k0", "k1", "k2"]);
	});

	test("all or none: one write fails, the ones before it are taken back and nothing is reported written", () => {
		const f = fixture(3, 2);
		expect(commitKeeps("ran", f.keeps)).toEqual({ written: [], failed: { what: "k2", reason: "disk full" } });
		expect(f.store).toEqual([]);
	});

	test("a write that throws counts as failed", () => {
		const f = fixture(1);
		const keeps: Keep[] = [...f.keeps, { what: "boom", write: () => { throw new Error("EACCES"); } }];
		expect(commitKeeps("ran", keeps)).toEqual({ written: [], failed: { what: "boom", reason: "EACCES" } });
		expect(f.store).toEqual([]);
	});
});

describe("TraceMonitor.clearIfNoReadSince (V21: a clear applies only to the history the person reviewed)", () => {
	const bash = (cmd: string) => ({ tool: "bash" as const, parsed: parseCommand(cmd, ENV.root, ENV) });

	test("no secret read since the card: the taint is cleared", () => {
		const m = new TraceMonitor(ENV);
		m.observe({ tool: "read", path: "/home/u/proj/.env" });
		const mark = m.secretReads;
		m.observe(bash("ls"));
		expect(m.clearIfNoReadSince(mark)).toBe(true);
		expect(m.taint).toBeNull();
	});

	test("a secret read while already tainted is still counted, so a later clear keeps the taint", () => {
		const m = new TraceMonitor(ENV);
		m.observe({ tool: "read", path: "/home/u/proj/.env" });
		const mark = m.secretReads;
		m.observe({ tool: "read", path: "/home/u/proj/.env.local" });
		expect(m.secretReads).toBe(mark + 1);
		expect(m.clearIfNoReadSince(mark)).toBe(false);
		expect(m.taint).toBe("read /home/u/proj/.env");
	});

	test("a bash secret read counts too", () => {
		const m = new TraceMonitor(ENV);
		m.observe({ tool: "read", path: "/home/u/proj/.env" });
		const mark = m.secretReads;
		m.observe(bash("cat .env"));
		expect(m.clearIfNoReadSince(mark)).toBe(false);
	});
});
