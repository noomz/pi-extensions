/**
 * Second Codex review of step 0, findings C7 to C13 (T21): the box-cost probe, the sandbox record log and the reader
 * filter stay bounded and never touch state they do not own. Temp dirs and fixture homes only.
 */
import { afterAll, describe, expect, spyOn, test } from "bun:test";
import { execFileSync, spawn } from "node:child_process";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { configuredHidden, fixedHidden } from "../src/box/policy.ts";
import { measureBoxCost } from "../src/box/cost.ts";
import { type BoxDeps, finishBox, recordWall, startBox } from "../src/box/run.ts";
import { createSeatbeltBackend, KeptLog, sandboxDenials, watchSandboxLog } from "../src/box/seatbelt.ts";
import { BoxState } from "../src/box/state.ts";
import type { BoxBackend, BoxPolicy } from "../src/box/types.ts";
import { CheckpointStore, readIfSmall } from "../src/checkpoint/store.ts";
import { type Env, withPathCache } from "../src/effects.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { parseCommand } from "../src/parse.ts";
import { filterReaderOutput, grepHits, type HiddenLists } from "../src/readers.ts";

const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-c7-")));
const kids: ReturnType<typeof spawn>[] = [];
afterAll(() => {
	for (const k of kids) k.kill("SIGKILL");
	fs.rmSync(home, { recursive: true, force: true });
});
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
let n = 0;
const dir = (name: string) => {
	const d = path.join(home, `${name}-${n++}`);
	fs.mkdirSync(d, { recursive: true });
	return d;
};
/** Opens fifo for writing after ms, so a reader that blocked on it wakes (a fixed reader never waits for it). */
const unblockLater = (fifo: string, ms: number) => {
	const k = spawn("/bin/sh", ["-c", `sleep ${ms / 1000}; : > "$1"`, "sh", fifo], { stdio: "ignore" });
	kids.push(k);
	return k;
};
const POLICY: BoxPolicy = { home, roots: [], project: [], writable: [], shared: [], readOnly: [], never: [], checkpointRoots: [], allowExact: [], hidden: [], hiddenPatterns: [], ipcHidden: [], stripEnv: [], network: "none" };

describe("Codex review 2, C7: a probe read never blocks on a FIFO", () => {
	test("readIfSmall returns empty for a FIFO at once, and reads a small regular file", () => {
		const d = dir("fifo");
		const fifo = path.join(d, ".gitignore");
		execFileSync("mkfifo", [fifo]);
		const k = unblockLater(fifo, 3000);
		const t = performance.now();
		expect(readIfSmall(fifo)).toBe("");
		expect(performance.now() - t).toBeLessThan(1000);
		k.kill("SIGKILL");
		const f = path.join(d, "small");
		fs.writeFileSync(f, "ignored/\n");
		expect(readIfSmall(f)).toBe("ignored/\n");
		fs.writeFileSync(f, "x".repeat((1 << 20) + 1));
		expect(readIfSmall(f)).toBe("");
		expect(readIfSmall(path.join(d, "missing"))).toBe("");
	});

	test("a dry run of a root whose .gitignore became a FIFO ends within its budget", async () => {
		const base = dir("ck");
		const root = dir("proj");
		fs.writeFileSync(path.join(root, "a.txt"), "a\n");
		fs.writeFileSync(path.join(root, ".gitignore"), "x/\n");
		const store = new CheckpointStore(base, { home });
		expect((await store.snapshot([root], "first")).ok).toBe(true);
		fs.rmSync(path.join(root, ".gitignore"));
		execFileSync("mkfifo", [path.join(root, ".gitignore")]);
		const k = unblockLater(path.join(root, ".gitignore"), 3000);
		const t = performance.now();
		await store.snapshot([root], "cost", { dryRun: true, lockTimeoutMs: 0, budgetMs: 800 });
		expect(performance.now() - t).toBeLessThan(2500);
		k.kill("SIGKILL");
	});
});

describe("Codex review 2, C13: a dry run never creates or repairs the shared store", () => {
	test("a changed shared exclude file is left as it is and the dry run skips", async () => {
		const base = dir("ck");
		const root = dir("proj");
		fs.writeFileSync(path.join(root, "a.txt"), "a\n");
		const store = new CheckpointStore(base, { home });
		expect((await store.snapshot([root], "first")).ok).toBe(true);
		const exclude = path.join(base, "store", "info", "exclude");
		fs.appendFileSync(exclude, "changed-by-someone\n");
		const before = { bytes: fs.readFileSync(exclude), mtime: fs.statSync(exclude).mtimeMs };
		await sleep(15);
		expect(await store.snapshot([root], "cost", { dryRun: true, lockTimeoutMs: 0 })).toMatchObject({ ok: false, why: "store-not-ready" });
		expect(fs.readFileSync(exclude).equals(before.bytes)).toBe(true);
		expect(fs.statSync(exclude).mtimeMs).toBe(before.mtime);
	});

	test("a missing store is skipped and not created", async () => {
		const base = dir("ck");
		const root = dir("proj");
		fs.writeFileSync(path.join(root, "a.txt"), "a\n");
		const store = new CheckpointStore(base, { home });
		expect((await store.snapshot([root], "first")).ok).toBe(true);
		fs.rmSync(path.join(base, "store"), { recursive: true, force: true });
		expect(await store.snapshot([root], "cost", { dryRun: true, lockTimeoutMs: 0 })).toMatchObject({ ok: false, why: "store-not-ready" });
		expect(fs.existsSync(path.join(base, "store"))).toBe(false);
	});
});

function fakeDeps(backend: BoxBackend): BoxDeps {
	const base = dir("ck");
	return { backend, store: new CheckpointStore(base, { home }), lockBase: base, boxDir: dir("box"), state: new BoxState() };
}

describe("Codex review 2, C8: probe cleanup never rejects unhandled", () => {
	const throwing = (name: BoxBackend["name"]): BoxBackend => ({
		name,
		available: () => true,
		wrap: (command) => ({
			command,
			cleanup: () => {
				throw new Error("EACCES: synthetic cleanup failure");
			},
			mode: "in-place",
		}),
		walls: () => [],
		selfTest: async () => ({ ok: true, detail: "fake" }),
	});
	const umb = dir("umb");
	const env: Env = { root: umb, home, cdpath: false };

	for (const abort of [false, true]) {
		test(`a cleanup that throws ${abort ? "after an abort " : ""}reaches no unhandledRejection listener`, async () => {
			const seen: unknown[] = [];
			const listen = (e: unknown) => seen.push(e);
			process.on("unhandledRejection", listen);
			try {
				const deps = fakeDeps(throwing("seatbelt"));
				const run = (_cmd: string, signal: AbortSignal) =>
					new Promise<{ code: number }>((resolve) => {
						const finish = () => resolve({ code: 0 });
						if (!abort) setTimeout(finish, 5);
						signal.addEventListener("abort", () => setTimeout(finish, 5), { once: true });
					});
				const pending = measureBoxCost(deps, env, parseCommand("true", umb, env).commands, { policy: POLICY, run });
				if (abort) {
					await sleep(5);
					deps.state.probe?.abort();
				}
				const r = await pending;
				expect(r).toMatchObject(abort ? { skipped: "aborted" } : { policy: "self-test" });
				await sleep(30);
				expect(seen).toEqual([]);
			} finally {
				process.off("unhandledRejection", listen);
			}
		});
	}

	test("a chmod that fails in wrap leaves no profile behind", () => {
		const profileDir = dir("profiles");
		const be = createSeatbeltBackend({ profileDir });
		const spy = spyOn(fs, "chmodSync").mockImplementation(() => {
			throw new Error("EPERM: synthetic chmod failure");
		});
		try {
			expect(() => be.wrap("true", home, POLICY, { shell: "/bin/bash", runId: "c8run" })).toThrow("synthetic chmod");
		} finally {
			spy.mockRestore();
		}
		expect(fs.readdirSync(profileDir)).toEqual([]);
	});
});

describe("Codex review 2, C9: a run finished after a session reset leaves the new session alone", () => {
	const walled = (collect: () => Promise<never[]>): BoxBackend => ({
		name: "fake",
		available: () => true,
		wrap: (command) => ({ command: `BOXED ${command}`, cleanup: () => {}, mode: "in-place" }),
		walls: () => [{ kind: "network" }],
		selfTest: async () => ({ ok: true, detail: "fake" }),
		watch: async () => ({ stop() {}, collect }),
	});
	async function started(backend: BoxBackend, id: string) {
		const deps = fakeDeps(backend);
		deps.state.enabled = true;
		deps.state.ready = Promise.resolve(true);
		const umb = dir("umb");
		const env: Env = { root: umb, home, cdpath: false };
		const command = "curl https://example.test";
		const s = await startBox(deps, { d: { parsed: parseCommand(command, umb, env) } as never, command, cwd: umb, env, toolCallId: id, follows: false, roots: [] });
		if (!s.ok) throw new Error(s.why);
		deps.state.boxed.set(id, s.run);
		return { deps, run: s.run };
	}
	const event = (wrapped: string) => ({ input: { command: wrapped }, content: [{ type: "text", text: "curl: (7) Failed to connect\n" }] });

	test("reset during the 20 ms collect: no retry state, and the new run under the same id stays", async () => {
		let onCollect = () => {};
		const { deps, run } = await started(
			walled(async () => {
				await sleep(20);
				onCollect();
				return [];
			}),
			"c9",
		);
		const newer = { ...run };
		onCollect = () => {
			deps.state.reset();
			deps.state.boxed.set("c9", newer);
		};
		const res = await finishBox(deps, "c9", run, event(run.wrapped), () => {});
		// T22 (G10): finishBox hands the walls to its caller; a stale run hands none.
		expect(res.wall).toBeUndefined();
		expect(deps.state.needsOutside.size).toBe(0);
		expect(deps.state.wallUnits.size).toBe(0);
		expect(deps.state.wallPrograms.size).toBe(0);
		expect(deps.state.boxed.get("c9")).toBe(newer);
		expect(res.stale).toBe(true);
	});

	test("control: with no reset the walled run sets its retry state", async () => {
		const { deps, run } = await started(walled(async () => []), "c9b");
		const res = await finishBox(deps, "c9b", run, event(run.wrapped), () => {});
		// T22 (G10): the caller records the walls (recordWall), after any card at the result.
		expect(deps.state.needsOutside.size).toBe(0);
		expect(res.wall).toBeDefined();
		if (res.wall) recordWall(deps.state, res.wall);
		expect(deps.state.needsOutside.size).toBe(1);
		expect(deps.state.boxed.has("c9b")).toBe(false);
		expect(res.stale).toBeUndefined();
	});
});

const KERNEL = { processID: 0, processImagePath: "/kernel", senderImagePath: "/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox" };
const rec = (msg: string, ts = "2026-12-18 10:00:00.000000+0700") => JSON.stringify({ eventMessage: msg, timestamp: ts, ...KERNEL });

class FakeLog extends EventEmitter {
	stdout = new EventEmitter();
	stderr = new EventEmitter();
	constructor(private onKill: (c: FakeLog) => void) {
		super();
		setTimeout(() => this.stderr.emit("data", Buffer.from("Filtering the log data using ...\n")), 1);
	}
	kill(): boolean {
		this.onKill(this);
		return true;
	}
}

describe("Codex review 2, C10: collect waits for the stream to drain", () => {
	test("a record whose last chunk arrives after the kill is parsed", async () => {
		const line = rec("Sandbox: cc(9) deny(1) file-write-create /repo/x\nPG-r1");
		const cut = Math.floor(line.length / 2);
		let child!: FakeLog;
		const watch = await watchSandboxLog(1000, () => {
			child = new FakeLog((c) => setTimeout(() => (c.stdout.emit("data", Buffer.from(line.slice(cut))), c.emit("close", null)), 40));
			return child as never;
		});
		if (!watch) throw new Error("no watch");
		child.stdout.emit("data", Buffer.from(line.slice(0, cut)));
		const denials = await watch.collect(20);
		expect(denials.map((d) => d.path)).toEqual(["/repo/x"]);
		expect(watch.truncated).toBe(false);
	});

	test("a stream that never closes is collected within the bound and marked incomplete", async () => {
		const watch = await watchSandboxLog(1000, () => new FakeLog(() => {}) as never);
		if (!watch) throw new Error("no watch");
		const t = performance.now();
		await watch.collect(20);
		expect(performance.now() - t).toBeLessThan(600);
		expect(watch.truncated).toBe(true);
	});
});

describe("Codex review 2, C11: the record cap reads the record's own operation", () => {
	test("denied reads of paths named like walls are log lines, capped", () => {
		const log = new KeptLog({ lines: 1, bytes: 1 << 20 });
		for (let i = 0; i < 10; i++) log.add(rec(`Sandbox: cat(${i}) deny(1) file-read-data /root/file-write-test-${i}\nPG-r1`));
		log.add(rec("Sandbox: cat(1) deny(1) file-read-data /root/network-outbound\nPG-r1"));
		expect(log.truncated).toBe(true);
		expect(log.denials()).toHaveLength(1);
	});

	test("repeated wall records are kept once, and distinct ones up to their own bound", () => {
		const log = new KeptLog({ lines: 10, bytes: 1 << 20 }, { lines: 3, bytes: 1 << 20 });
		for (let i = 0; i < 20; i++) log.add(rec("Sandbox: curl(5) deny(1) network-outbound remote:*:443", `2026-12-18 10:00:0${i % 10}.000000+0700`));
		expect(log.denials()).toHaveLength(1);
		expect(log.truncated).toBe(false);
		for (let i = 0; i < 5; i++) log.add(rec(`Sandbox: cc(9) deny(1) file-write-create /repo/w${i}`));
		expect(log.denials().filter((d) => d.op === "file-write-create")).toHaveLength(2);
		expect(log.truncated).toBe(true);
	});

	test("the byte cap counts encoded bytes", () => {
		const line = rec(`Sandbox: cc(9) deny(1) mach-lookup ${"é".repeat(200)}\nPG-r1`);
		const log = new KeptLog({ lines: 10, bytes: line.length + 1 });
		log.add(line);
		expect(log.truncated).toBe(true);
		expect(log.denials()).toEqual([]);
	});
});

describe("Codex review 2, C12: grep filter work is bounded", () => {
	const fx = dir("readers");
	const proj = path.join(fx, "proj");
	fs.mkdirSync(path.join(proj, "src"), { recursive: true });
	fs.writeFileSync(path.join(proj, "src/a.ts"), "placeholder\n");
	fs.writeFileSync(path.join(proj, ".env"), "placeholder\n");
	const env: Env = { root: proj, home: fx, cdpath: false };
	const lists: HiddenLists = { fixed: fixedHidden(env), configured: configuredHidden(env, {}) };
	const count = (text: string) => {
		const native = spyOn(fs.realpathSync, "native");
		try {
			native.mockClear();
			const mon = new TraceMonitor(env);
			const shown = withPathCache(() => {
				const f = filterReaderOutput("grep", text, proj, lists, env);
				for (const p of grepHits(f.text, proj)) mon.observe({ tool: "grep", path: p }, false);
				// The session replay reads unfiltered text (guard.ts session_start).
				for (const p of grepHits(text, proj)) mon.observe({ tool: "grep", path: p }, false);
				return f;
			});
			return { calls: native.mock.calls.length, shown, taint: mon.taint };
		} finally {
			native.mockRestore();
		}
	};

	test("100 distinct lines full of separators: dropped, and few realpath calls", () => {
		const text = Array.from({ length: 100 }, (_, i) => `src/a.ts:${i + 1}: ${"x:1: ".repeat(35)}`).join("\n");
		const r = count(text);
		expect(r.shown.dropped).toBe(100);
		expect(r.calls).toBeLessThan(50);
	});

	test("100 distinct lines with a few separators each: kept, and few realpath calls", () => {
		const text = Array.from({ length: 100 }, (_, i) => `src/a.ts:${i + 1}: ${"x:1: ".repeat(3)}`).join("\n");
		const r = count(text);
		expect(r.shown.dropped).toBe(0);
		expect(r.calls).toBeLessThan(50);
	});

	test("a hidden file's line is still dropped and still taints from the raw text", () => {
		const r = count(`src/a.ts:1: ok\n.env:1: ${"x:1: ".repeat(35)}`);
		expect(r.shown.text).toBe("src/a.ts:1: ok");
		expect(r.taint).not.toBeNull();
	});
});
