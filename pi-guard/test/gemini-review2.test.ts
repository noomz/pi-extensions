/**
 * Second Gemini review of step 0 (G2-3, G2-4, G2-9; T21): a stale run after a session reset, the record log's bounds and
 * the log stream's decoding. Temp dirs and fixture homes only.
 */
import { afterAll, describe, expect, test } from "bun:test";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { type BoxDeps, finishBox, startBox } from "../src/box/run.ts";
import { KeptLog, watchSandboxLog } from "../src/box/seatbelt.ts";
import { BoxState } from "../src/box/state.ts";
import type { BoxBackend } from "../src/box/types.ts";
import { recordedOf } from "../src/box/walls.ts";
import { CheckpointStore } from "../src/checkpoint/store.ts";
import type { Env } from "../src/effects.ts";
import { parseCommand } from "../src/parse.ts";

const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-g2-")));
afterAll(() => fs.rmSync(home, { recursive: true, force: true }));
let n = 0;
const dir = (name: string) => {
	const d = path.join(home, `${name}-${n++}`);
	fs.mkdirSync(d, { recursive: true });
	return d;
};
const KERNEL = { processID: 0, processImagePath: "/kernel", senderImagePath: "/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox" };
const rec = (msg: string, ts = "2026-12-18 10:00:00.000000+0700") => JSON.stringify({ eventMessage: msg, timestamp: ts, ...KERNEL });

describe("Gemini review 2, G2-4: repeated records cost no room in the record log", () => {
	test("5,500 identical marked wall denials, then one read denial: the read is kept, nothing is truncated, the repeats are counted", () => {
		const log = new KeptLog();
		const wall = rec("Sandbox: cc(9) deny(1) file-write-create /repo/ro/x\nPG-r1");
		for (let i = 0; i < 5500; i++) log.add(wall);
		log.add(rec("Sandbox: cat(4) deny(1) file-read-data /home/.ssh/id_x\nPG-r1"));
		expect(log.truncated).toBe(false);
		const kept = log.denials();
		expect(kept.map((d) => [d.op, d.path, d.count])).toEqual([
			["file-write-create", "/repo/ro/x", 5500],
			["file-read-data", "/home/.ssh/id_x", undefined],
		]);
		const t = kept[0].time as number;
		expect(recordedOf(kept, t - 1, t + 1, "PG-r1")).toEqual([
			{ op: "file-write-create", target: "/repo/ro/x", process: "cc", attributed: true, count: 5500 },
			{ op: "file-read-data", target: "/home/.ssh/id_x", process: "cat", attributed: true },
		]);
	});

	test("a repeat seen later widens its record's time span, and the span decides whether the run's window holds it", () => {
		const log = new KeptLog();
		log.add(rec("Sandbox: cc(9) deny(1) mach-lookup com.apple.lsd\nPG-r1", "2026-12-18 10:00:00.000000+0700"));
		log.add(rec("Sandbox: cc(9) deny(1) mach-lookup com.apple.lsd\nPG-r1", "2026-12-18 10:00:05.000000+0700"));
		const [d] = log.denials();
		const first = d.time as number;
		expect(d.lastTime).toBe(first + 5000);
		expect(recordedOf([d], first + 4000, first + 6000, "PG-r1")).toEqual([{ op: "mach-lookup", target: "com.apple.lsd", process: "cc", attributed: true, count: 2 }]);
		expect(recordedOf([d], first + 6000, first + 7000, "PG-r1")).toEqual([]);
	});
});

class FakeLog extends EventEmitter {
	stdout = new EventEmitter();
	stderr = new EventEmitter();
	constructor() {
		super();
		setTimeout(() => this.stderr.emit("data", Buffer.from("Filtering the log data using ...\n")), 1);
	}
	kill(): boolean {
		setTimeout(() => this.emit("close", null), 1);
		return true;
	}
}

describe("Gemini review 2, G2-9: the log stream is decoded across chunks", () => {
	test("a multi-byte path split between two chunks is read whole", async () => {
		const target = `/repo/caf${String.fromCodePoint(0xe9)}/${String.fromCodePoint(0x1f600)}x`;
		const bytes = Buffer.from(`${rec(`Sandbox: cc(9) deny(1) file-write-create ${target}\nPG-r1`)}\n`, "utf8");
		let child!: FakeLog;
		const watch = await watchSandboxLog(1000, () => (child = new FakeLog()) as never);
		if (!watch) throw new Error("no watch");
		// Cut inside the e-acute (2 bytes) and inside the emoji (4 bytes).
		const e = bytes.indexOf(0xc3);
		const f = bytes.indexOf(0xf0);
		for (const part of [bytes.subarray(0, e + 1), bytes.subarray(e + 1, f + 2), bytes.subarray(f + 2)]) child.stdout.emit("data", part);
		expect((await watch.collect(5)).map((d) => d.path)).toEqual([target]);
	});
});

describe("Gemini review 2, G2-3: a run that never ran, finished after a reset, is stale", () => {
	const fake: BoxBackend = {
		name: "fake",
		available: () => true,
		wrap: (command) => ({ command: `BOXED ${command}`, cleanup: () => {}, mode: "in-place" }),
		walls: () => [],
		selfTest: async () => ({ ok: true, detail: "fake" }),
	};
	for (const reset of [true, false]) {
		test(`aborted before it ran, ${reset ? "after" : "with no"} reset`, async () => {
			const base = dir("ck");
			const deps: BoxDeps = { backend: fake, store: new CheckpointStore(base, { home }), lockBase: base, boxDir: dir("box"), state: new BoxState() };
			deps.state.enabled = true;
			deps.state.ready = Promise.resolve(true);
			const umb = dir("umb");
			const env: Env = { root: umb, home, cdpath: false };
			const s = await startBox(deps, { d: { parsed: parseCommand("true", umb, env) } as never, command: "true", cwd: umb, env, toolCallId: "nr", follows: false, roots: [] });
			if (!s.ok) throw new Error(s.why);
			s.run.aborted = "stopped";
			if (reset) deps.state.reset();
			const res = await finishBox(deps, "nr", s.run, { input: { command: s.run.wrapped }, content: [] }, () => {});
			expect([res.notRun, res.stale]).toEqual(["stopped", reset ? true : undefined]);
		});
	}
});
