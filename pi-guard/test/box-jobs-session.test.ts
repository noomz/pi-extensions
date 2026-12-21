/**
 * SPEC-boundary I.job, V39 (T24 Task 6, D8, D9): jobs end with the session, a reload adopts them, a new session in the same
 * pi ends the old one's, and other sessions' jobs are named (live owner) or stopped (gone owner). Real guard-door, real
 * sandbox-exec, the guard wired to a stub pi; every scan and stop is checked to name only markers that exist (one missing
 * marker makes guard-door exit 2 and stop nothing).
 */
import { afterAll, afterEach, describe, expect, spyOn, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { getAllTools } from "./builtin-tools.ts";
import { type JobRun, jobRunOf } from "../src/box/jobs.ts";
import { createSeatbeltBackend } from "../src/box/seatbelt.ts";
import type { BoxBackend } from "../src/box/types.ts";
import { CheckpointStore } from "../src/checkpoint/store.ts";

const compiler = process.platform === "darwin" && (() => {
	try {
		execFileSync("/usr/bin/xcrun", ["--find", "clang"], { stdio: "ignore" });
		return true;
	} catch {
		return false;
	}
})();
if (!compiler) console.log("skip: T24 Task 6 session tests need macOS and a C compiler");

const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgjss-"));
const home = path.join(top, "h");
const root = path.join(home, "proj");
const vol = path.join(top, "vol");
for (const d of [root, vol]) fs.mkdirSync(d, { recursive: true });
fs.writeFileSync(path.join(root, "a.txt"), "a\n");
execFileSync("git", ["init", "-q", "."], { cwd: root });
const homedir = spyOn(os, "homedir").mockReturnValue(home);
const pids = new Set<number>();
const alive = (pid: number) => {
	try {
		process.kill(pid, 0);
		return true;
	} catch {
		return false;
	}
};
afterEach(() => {
	for (const pid of pids) if (alive(pid)) process.kill(pid, "SIGKILL");
	pids.clear();
});
afterAll(() => {
	homedir.mockRestore();
	fs.rmSync(top, { recursive: true, force: true });
});

/** Every marker a scan or stop named that did not exist at that moment. */
const missing: string[] = [];
/** guard-door modes called, by instance. */
const calls: string[][] = [];
const checkedRun = (bin: string): JobRun => {
	const real = jobRunOf(bin);
	return async (args) => {
		calls.push(args);
		if (args[0] === "--scan" || args[0] === "--stop") for (const m of args.slice(args[0] === "--stop" ? 3 : 2)) if (!fs.existsSync(m)) missing.push(m);
		return real(args);
	};
};
const backend: BoxBackend = { ...createSeatbeltBackend({ profileDir: path.join(top, "profiles") }), selfTest: async () => ({ ok: true, detail: "" }) };
const scratch = async () => ({ mount: vol, dev: fs.statSync(vol).dev, writable: vol, tmp: vol, cache: vol, bin: vol });
const configFile = path.join(home, ".pi", "agent", "pi-guard.json");
fs.mkdirSync(path.dirname(configFile), { recursive: true });
fs.writeFileSync(configFile, JSON.stringify({ sandbox: "on" }));

type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;
type Out = { content?: { type: string; text: string }[] } | undefined;
const theme = { fg: (_c: string, s: string) => s, bold: (s: string) => s, bg: (_c: string, s: string) => s, inverse: (s: string) => s };

/** One pi with the guard loaded (a second instance stands for another pi session's start in the same home). */
async function instance(o: { backend?: BoxBackend } = {}) {
	const handlers = new Map<string, Handler>();
	const commands = new Map<string, { handler: (args: string, ctx: unknown) => Promise<void> }>();
	const entries: { type: "custom"; customType: string; data: Record<string, unknown> }[] = [];
	const pi = {
		on: (name: string, h: Handler) => void handlers.set(name, h),
		registerCommand: (name: string, c: never) => void commands.set(name, c),
		registerToolRenderer: () => {},
		getAllTools,
		exec: async () => ({ code: 1, stdout: "", stderr: "" }),
		appendEntry: (customType: string, data: Record<string, unknown>) => void entries.push({ type: "custom", customType, data }),
	};
	const mod = await import("../extensions/guard.ts");
	mod.createGuard(pi as never, { home, box: o.backend ?? backend, scratch, checkpoints: new CheckpointStore(path.join(home, ".pi/agent/pi-guard/checkpoints"), { home }), jobRun: checkedRun });
	let sid = "";
	const notes: string[] = [];
	const ctx = {
		cwd: root,
		hasUI: true,
		mode: "tui",
		isProjectTrusted: () => true,
		sessionManager: { getBranch: () => entries, getSessionId: () => sid },
		modelRegistry: { findOfType: () => undefined },
		signal: undefined,
		ui: { theme, notify: (m: string) => void notes.push(m), setStatus: () => {}, input: async () => undefined, select: async () => undefined, confirm: async () => false, custom: async () => undefined },
	};
	const guard = async (args: string) => {
		const before = notes.length;
		await commands.get("guard")?.handler(args, ctx);
		return notes.slice(before).join("\n");
	};
	/** A session start; resolves once the door (and with it jobs) is ready. */
	const begin = async (id: string) => {
		sid = id;
		await handlers.get("session_start")?.({ type: "session_start" }, ctx);
		for (let i = 0; i < 600; i++) {
			if ((await guard("boundary")).includes("ssh, git (built-in)")) return;
			await Bun.sleep(50);
		}
		throw new Error("the door did not become ready");
	};
	const startRaw = (id: string) => ((sid = id), handlers.get("session_start")?.({ type: "session_start" }, ctx));
	const end = (reason: string) => handlers.get("session_shutdown")?.({ type: "session_shutdown", reason }, ctx);
	/** One bash call: the guard's gate, the boxed run, and its tool_result. */
	const run = async (command: string, id: string): Promise<string> => {
		const c = { type: "tool_call", toolName: "bash", toolCallId: id, input: { command } };
		const r = (await handlers.get("tool_call")?.(c, ctx)) as { block?: boolean; reason?: string } | undefined;
		if (r?.block) throw new Error(`blocked: ${r.reason}`);
		const p = Bun.spawn(["/bin/bash", "-c", c.input.command], { cwd: root, env: { PATH: "/usr/bin:/bin", HOME: home }, stdout: "pipe", stderr: "pipe" });
		const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
		const res = (await handlers.get("tool_result")?.({ type: "tool_result", toolName: "bash", toolCallId: id, input: c.input, content: [{ type: "text", text: out + err }], isError: code !== 0 }, ctx)) as Out;
		await handlers.get("tool_execution_end")?.({ toolCallId: id, toolName: "bash", durationMs: 1 }, ctx);
		return (res?.content ?? []).map((x) => x.text).join("");
	};
	const log = (type: string) => entries.map((e) => e.data).filter((d) => d.type === type);
	const jobPids = () => log("job").filter((d) => d.event === "start" || d.event === "adopted").flatMap((d) => d.pids as number[]);
	return { begin, startRaw, end, run, guard, log, jobPids, notes, entries };
}

const sDir = path.join(home, ".local/state/pi-guard/s");
const records = () => (fs.existsSync(sDir) ? fs.readdirSync(sDir).filter((n) => n.endsWith(".jobs")) : []);
const markerDirs = () => {
	const d = path.join(home, ".local/state/pi-guard-run");
	return fs.existsSync(d) ? fs.readdirSync(d).filter((n) => n !== "control") : [];
};

describe.if(!!compiler)("T24 Task 6: jobs end with the session (real guard-door and sandbox)", () => {
	test("session end stops every job, the one that ignores SIGTERM too, and leaves nothing: job/stopped each, jobs-end left []", async () => {
		const a = await instance();
		await a.begin("sess-end");
		expect(await a.run("sleep 61 >/dev/null 2>&1 &", "e1")).toContain("pi-guard: this call left a job running in the sandbox: j1 (sleep ");
		expect(await a.run("trap '' TERM; sleep 62 >/dev/null 2>&1 &", "e2")).toContain("j2 (sleep ");
		expect(await a.run("( sleep 63 >/dev/null 2>&1 & ) &", "e3")).toContain("j3 (sleep ");
		const started = a.jobPids();
		for (const p of started) pids.add(p);
		expect(started.length).toBe(3);
		expect(records().length).toBe(1);
		await a.end("quit");
		expect(started.filter(alive)).toEqual([]);
		expect(a.log("job").filter((d) => d.event === "stopped").map((d) => d.id)).toEqual(["j1", "j2", "j3"]);
		expect(a.log("jobs-end")).toMatchObject([{ reason: "shutdown", stopped: ["j1", "j2", "j3"], left: [] }]);
		expect(records()).toEqual([]);
		expect(markerDirs()).toEqual([]);
	}, 120_000);

	test("reload adopts: the job runs on, is adopted once with its id, a new job gets j2, and the final end stops both and removes both starts' places", async () => {
		const a = await instance();
		await a.begin("sess-reload");
		await a.run("sleep 64 >/dev/null 2>&1 &", "r1");
		const [first] = a.jobPids();
		pids.add(first);
		await a.end("reload");
		expect(alive(first)).toBe(true);
		expect(records().length).toBe(1);
		await a.begin("sess-reload");
		expect(a.log("job").filter((d) => d.event === "adopted").map((d) => d.id)).toEqual(["j1"]);
		expect(await a.run("sleep 65 >/dev/null 2>&1 &", "r2")).toContain("j2 (sleep ");
		for (const p of a.jobPids()) pids.add(p);
		expect(records().length).toBe(2);
		await a.end("quit");
		expect([...pids].filter(alive)).toEqual([]);
		expect(a.log("jobs-end").at(-1)).toMatchObject({ stopped: ["j1", "j2"], left: [] });
		expect(records()).toEqual([]);
		expect(markerDirs()).toEqual([]);
	}, 120_000);

	test("a new session in the same pi with no session_shutdown ends the previous session's jobs first", async () => {
		const a = await instance();
		await a.begin("sess-a");
		await a.run("sleep 66 >/dev/null 2>&1 &", "s1");
		const [p] = a.jobPids();
		pids.add(p);
		await a.begin("sess-b");
		expect(alive(p)).toBe(false);
		expect(a.log("jobs-end")).toMatchObject([{ reason: "switch", stopped: ["j1"], left: [] }]);
		await a.end("quit");
	}, 120_000);

	test("another start's leftover: a live owner's is named and never stopped; a gone owner's (wrong start time) is stopped and logged", async () => {
		const a = await instance();
		const b = await instance();
		await a.begin("sess-owner");
		await a.run("sleep 67 >/dev/null 2>&1 &", "l1");
		const [p] = a.jobPids();
		pids.add(p);
		await b.begin("sess-other");
		expect(alive(p)).toBe(true);
		expect(b.notes.join("\n")).toContain("another pi session still runs jobs in the sandbox: sleep ");
		// The record now names an owner whose start time does not match: guard-door --alive says gone (pid reuse).
		const [rec] = records().filter((n) => JSON.parse(fs.readFileSync(path.join(sDir, n), "utf8")).session === "sess-owner");
		const file = path.join(sDir, rec);
		fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, "utf8")), owner: { pid: process.pid, start: "1.000001" } }));
		await b.begin("sess-other2");
		for (let i = 0; i < 40 && alive(p); i++) await Bun.sleep(50);
		expect(alive(p)).toBe(false);
		expect(b.log("job").filter((d) => d.event === "stopped").map((d) => d.id)).toEqual([`${rec.slice(0, -".jobs".length)}:j1`]);
		expect(b.notes.join("\n")).toContain("an ended session left jobs running in the sandbox (sleep 67 >/dev/null 2>&1 &); stopped.");
		await a.end("quit");
		await b.end("quit");
	}, 120_000);

	test("no scan or stop ever named a marker that did not exist", () => {
		expect(missing).toEqual([]);
	});
});

describe("T24 Task 6, test 8: jobs off (a bwrap-named backend): session end calls no guard-door mode", () => {
	test("start and end of a session with no Seatbelt: no scan, no stop", async () => {
		const n = calls.length;
		const bwrap: BoxBackend = { name: "bwrap", available: () => true, wrap: (command) => ({ command, cleanup: () => {}, mode: "in-place" }), walls: () => [], selfTest: async () => ({ ok: true, detail: "" }) };
		const a = await instance({ backend: bwrap });
		await a.startRaw("sess-linux");
		await expect(a.run("sleep 5 &", "x1")).rejects.toThrow("■ refused by pi-guard (unsupervised job): ");
		await a.end("quit");
		expect(calls.length).toBe(n);
		expect(a.log("jobs-end")).toEqual([]);
	});
});
