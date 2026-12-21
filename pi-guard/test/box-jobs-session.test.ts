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
import { buildFixture } from "./fixtures/jobs/build.ts";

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
/** Faults a test turns on: a --stop that leaves everything running (exit 3, what a scan finds), an --alive that exits 2,
 * a slow --scan; onScan sees each --scan as it starts. */
const fault: { stopLeaves?: boolean; aliveCode?: number; scanDelay?: number; onScan?: () => void } = {};
/** --scan calls running now, and the most at once. */
const scans = { now: 0, most: 0 };
const checkedRun = (bin: string): JobRun => {
	const real = jobRunOf(bin);
	return async (args) => {
		calls.push(args);
		if (args[0] === "--scan" || args[0] === "--stop") for (const m of args.slice(args[0] === "--stop" ? 3 : 2)) if (!fs.existsSync(m)) missing.push(m);
		if (args[0] === "--stop" && fault.stopLeaves) return { code: 3, stdout: (await real(["--scan", ...args.slice(2)])).stdout };
		if (args[0] === "--alive" && fault.aliveCode !== undefined) return { code: fault.aliveCode, stdout: "" };
		if (args[0] !== "--scan") return real(args);
		fault.onScan?.();
		scans.most = Math.max(scans.most, ++scans.now);
		try {
			if (fault.scanDelay) await Bun.sleep(fault.scanDelay);
			return await real(args);
		} finally {
			scans.now--;
		}
	};
};
afterEach(() => {
	delete fault.stopLeaves;
	delete fault.aliveCode;
	delete fault.scanDelay;
	delete fault.onScan;
});
const backend: BoxBackend = { ...createSeatbeltBackend({ profileDir: path.join(top, "profiles") }), selfTest: async () => ({ ok: true, detail: "" }) };
const scratch = async () => ({ mount: vol, dev: fs.statSync(vol).dev, writable: vol, tmp: vol, cache: vol, bin: vol });
const configFile = path.join(home, ".pi", "agent", "pi-guard.json");
fs.mkdirSync(path.dirname(configFile), { recursive: true });
fs.writeFileSync(configFile, JSON.stringify({ sandbox: "on" }));

type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;
type Out = { content?: { type: string; text: string }[] } | undefined;
const theme = { fg: (_c: string, s: string) => s, bold: (s: string) => s, bg: (_c: string, s: string) => s, inverse: (s: string) => s };

/** One pi with the guard loaded (a second instance stands for another pi session's start in the same home). */
async function instance(o: { backend?: BoxBackend; build?: () => Promise<{ ok: false; why: string }>; select?: (title: string) => string | undefined } = {}) {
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
	mod.createGuard(pi as never, { home, box: o.backend ?? backend, scratch, checkpoints: new CheckpointStore(path.join(home, ".pi/agent/pi-guard/checkpoints"), { home }), jobRun: checkedRun, ...(o.build ? { door: { build: o.build } } : {}) });
	let sid = "";
	const notes: string[] = [];
	let status = "";
	const ctx = {
		cwd: root,
		hasUI: true,
		// T24 P3.2: with select, cards are answered in rpc mode (ui.select), as a door-job card needs.
		mode: o.select ? "rpc" : "tui",
		isProjectTrusted: () => true,
		sessionManager: { getBranch: () => entries, getSessionId: () => sid },
		modelRegistry: { findOfType: () => undefined },
		signal: undefined,
		ui: { theme, notify: (m: string) => void notes.push(m), setStatus: (_k: string, v: string | undefined) => void (status = v ?? ""), input: async () => undefined, select: async (title: string) => o.select?.(title), confirm: async () => false, custom: async () => undefined },
	};
	const guard = async (args: string, yes = false) => {
		const before = notes.length;
		await commands.get("guard")?.handler(args, yes ? { ...ctx, mode: "rpc", ui: { ...ctx.ui, confirm: async () => true } } : ctx);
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
	/** T24 P3.2: as run, but the command's own output too (stdout and stderr, then the result the guard returns). */
	const runAll = async (command: string, id: string): Promise<string> => {
		const c = { type: "tool_call", toolName: "bash", toolCallId: id, input: { command } };
		const r = (await handlers.get("tool_call")?.(c, ctx)) as { block?: boolean; reason?: string } | undefined;
		if (r?.block) throw new Error(`blocked: ${r.reason}`);
		const p = Bun.spawn(["/bin/bash", "-c", c.input.command], { cwd: root, env: { PATH: "/usr/bin:/bin", HOME: home }, stdout: "pipe", stderr: "pipe" });
		const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
		const res = (await handlers.get("tool_result")?.({ type: "tool_result", toolName: "bash", toolCallId: id, input: c.input, content: [{ type: "text", text: out + err }], isError: code !== 0 }, ctx)) as Out;
		await handlers.get("tool_execution_end")?.({ toolCallId: id, toolName: "bash", durationMs: 1 }, ctx);
		return `${out}${err}${(res?.content ?? []).map((x) => x.text).join("")}`;
	};
	/** A bash call through the gate only; its (wrapped) input, to run and deliver later. */
	const call = async (command: string, id: string) => {
		const c = { type: "tool_call", toolName: "bash", toolCallId: id, input: { command } };
		const r = (await handlers.get("tool_call")?.(c, ctx)) as { block?: boolean; reason?: string } | undefined;
		if (r?.block) throw new Error(`blocked: ${r.reason}`);
		return c;
	};
	/** A tool_result (and its tool_execution_end) for any tool. */
	const deliver = async (toolName: string, id: string, input: unknown, text = "") => {
		const res = (await handlers.get("tool_result")?.({ type: "tool_result", toolName, toolCallId: id, input, content: [{ type: "text", text }], isError: false }, ctx)) as Out;
		await handlers.get("tool_execution_end")?.({ toolCallId: id, toolName, durationMs: 1 }, ctx);
		return (res?.content ?? []).map((x) => x.text).join("");
	};
	const log = (type: string) => entries.map((e) => e.data).filter((d) => d.type === type);
	const jobPids = () => log("job").filter((d) => d.event === "start" || d.event === "adopted").flatMap((d) => d.pids as number[]);
	/** A call stopped with Esc after its run started: tool_execution_end and no tool_result. */
	const esc = async (command: string, id: string) => {
		const c = { type: "tool_call", toolName: "bash", toolCallId: id, input: { command } };
		const r = (await handlers.get("tool_call")?.(c, ctx)) as { block?: boolean; reason?: string } | undefined;
		if (r?.block) throw new Error(`blocked: ${r.reason}`);
		await Bun.spawn(["/bin/bash", "-c", c.input.command], { cwd: root, env: { PATH: "/usr/bin:/bin", HOME: home }, stdout: "ignore", stderr: "ignore" }).exited;
		await handlers.get("tool_execution_end")?.({ toolCallId: id, toolName: "bash", durationMs: 1 }, ctx);
	};
	const gate = async (command: string, id: string, o: { hasUI?: boolean } = {}) => (await handlers.get("tool_call")?.({ type: "tool_call", toolName: "bash", toolCallId: id, input: { command } }, { ...ctx, hasUI: o.hasUI ?? true })) as { block?: boolean; reason?: string } | undefined;
	/** The prompt guidelines before_agent_start adds, for a ctx with or without UI. */
	const prompt = async (hasUI = true) => {
		const promptGuidelines: string[] = [];
		await handlers.get("before_agent_start")?.({ type: "before_agent_start", systemPromptOptions: { promptGuidelines } }, { ...ctx, hasUI });
		return promptGuidelines.join("\n");
	};
	return { begin, startRaw, end, run, runAll, esc, gate, call, deliver, guard, log, jobPids, notes, entries, prompt, status: () => status };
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

	test("Task 7: /guard boundary and /guard jobs list j1, the status line counts it, /guard stop j1 stops it, an unknown id is refused; Esc after the call still lists its job", async () => {
		const a = await instance();
		await a.begin("sess-cmd");
		expect(await a.guard("boundary")).toMatch(/\bjobs\b[^\n]*: none/);
		await a.run("sleep 68 >/dev/null 2>&1 &", "m1");
		const [p] = a.jobPids();
		pids.add(p);
		const view = await a.guard("boundary");
		expect(view).toMatch(/jobs: j1 {2}sleep 68 >\/dev\/null 2>&1 & {2}sleep \d+ {2}since /);
		expect(await a.guard("jobs")).toContain("  j1  sleep 68");
		expect(a.status()).toContain("jobs 1");
		expect(await a.guard("stop x9")).toBe("pi-guard: no such job: x9");
		expect(await a.guard("stop j1")).toBe("pi-guard: stopped j1");
		expect(alive(p)).toBe(false);
		expect(await a.guard("jobs")).toContain("no job of this session runs in the sandbox");
		expect(a.status()).not.toContain("jobs 1");
		await a.esc("sleep 69 >/dev/null 2>&1 &", "m2");
		expect(await a.guard("jobs")).toContain("  j2  sleep 69");
		expect(a.log("job").filter((d) => d.event === "start").map((d) => d.id)).toEqual(["j1", "j2"]);
		for (const q of a.jobPids()) pids.add(q);
		await a.end("quit");
		expect([...pids].filter(alive)).toEqual([]);
	}, 120_000);

	test("Task 7: jobs off paths keep the aeb7e07 refusal; a job that needs the host is refused as outside the sandbox; no UI is refused", async () => {
		const a = await instance();
		await a.begin("sess-off");
		const aeb = "■ refused by pi-guard (unsupervised job): starts a background job";
		// Needs the network: its route is the host, never a job.
		expect((await a.gate("curl -s https://example.com/x >/dev/null &", "o1"))?.reason).toEndWith("(it would run outside the sandbox)");
		// No UI: jobs are not ready, so decide() refuses as at aeb7e07 (no "why" suffix).
		expect((await a.gate("sleep 5 &", "o2", { hasUI: false }))?.reason).toStartWith(aeb);
		// Review C1 L1: the prompt says so too (V36: the view and the prompt follow what admission does).
		expect(await a.prompt(true)).toContain("Jobs: a command ending in &");
		expect(await a.prompt(false)).toContain("Jobs: off (no person in the session to answer a card)");
		await a.guard("off", true);
		const off = await a.gate("sleep 5 &", "o3");
		expect(off?.block).toBe(true);
		expect(off?.reason).toStartWith(aeb);
		expect(await a.guard("boundary")).toContain("jobs: off (/guard off)");
		await a.guard("on");
		await a.end("quit");
	}, 120_000);

	test("Task 7, kill -9 case: a gone owner's leftover is stopped at session start, the status line names it, /guard jobs lists it; a live owner's leftover cannot be stopped from here", async () => {
		const a = await instance();
		const b = await instance();
		await a.begin("sess-k9");
		await a.run("sleep 70 >/dev/null 2>&1 &", "k1");
		const [p] = a.jobPids();
		pids.add(p);
		const [rec] = records().filter((n) => JSON.parse(fs.readFileSync(path.join(sDir, n), "utf8")).session === "sess-k9");
		const name = rec.slice(0, -".jobs".length);
		await b.begin("sess-k9-live");
		expect(await b.guard(`stop ${name}:j1`)).toBe(`pi-guard: ${name}:j1 belongs to a session that may still run (pi ${process.pid}); it stops when that session ends`);
		expect(alive(p)).toBe(true);
		const file = path.join(sDir, rec);
		fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, "utf8")), owner: { pid: process.pid, start: "1.000001" } }));
		await b.begin("sess-k9-next");
		expect(alive(p)).toBe(false);
		expect(b.status()).toContain("1 left by an ended session, stopped");
		const jobs = await b.guard("jobs");
		expect(jobs).toContain(`  ${name} (pi ${process.pid}, owner gone, stopped)`);
		expect(jobs).toContain(`    ${name}:j1  sleep 70`);
		await a.end("quit");
		await b.end("quit");
	}, 120_000);

	test("G1 test 9, review C1 M2: two reloads in a row: each job listed once, ids never collide, and the end stops all and removes every start's places", async () => {
		const a = await instance();
		await a.begin("sess-2r");
		await a.run("sleep 74 >/dev/null 2>&1 &", "t1");
		await a.end("reload");
		await a.begin("sess-2r");
		expect(await a.run("sleep 75 >/dev/null 2>&1 &", "t2")).toContain("j2 (sleep ");
		await a.end("reload");
		await a.begin("sess-2r");
		for (const p of a.jobPids()) pids.add(p);
		const jobs = await a.guard("jobs");
		expect(jobs.match(/^ {2}j\d+ /gm)).toEqual(["  j1 ", "  j2 "]);
		expect(await a.run("sleep 76 >/dev/null 2>&1 &", "t3")).toContain("j3 (sleep ");
		for (const p of a.jobPids()) pids.add(p);
		expect(records().length).toBe(3);
		await a.end("quit");
		expect([...pids].filter(alive)).toEqual([]);
		expect(a.log("jobs-end").at(-1)).toMatchObject({ stopped: ["j1", "j2", "j3"], left: [] });
		expect(records()).toEqual([]);
		expect(markerDirs()).toEqual([]);
	}, 120_000);

	test("G1 test 13: a reloaded session's old place survives another session's sweep past SWEEP_GRACE_MS", async () => {
		const a = await instance();
		const b = await instance();
		await a.begin("sess-13");
		await a.run("sleep 77 >/dev/null 2>&1 &", "g1");
		const [p] = a.jobPids();
		pids.add(p);
		const [old] = records().filter((n) => JSON.parse(fs.readFileSync(path.join(sDir, n), "utf8")).session === "sess-13");
		const name = old.slice(0, -".jobs".length);
		await a.end("reload");
		await a.begin("sess-13");
		const past = new Date(Date.now() - 10 * 60_000);
		const runs = path.join(home, ".local/state/pi-guard-run", name);
		for (const f of [path.join(sDir, old), path.join(sDir, `${name}.owner`), runs]) if (fs.existsSync(f)) fs.utimesSync(f, past, past);
		await b.begin("sess-13-other");
		expect(fs.existsSync(path.join(sDir, old))).toBe(true);
		expect(fs.existsSync(runs)).toBe(true);
		expect(alive(p)).toBe(true);
		await b.end("quit");
		await a.end("quit");
		expect(alive(p)).toBe(false);
		expect(fs.existsSync(runs)).toBe(false);
	}, 120_000);

	test("review C1 H4: the session's job record exists from the session's start, before any call (a crash before a job's record write leaves it findable)", async () => {
		const a = await instance();
		await a.begin("sess-h4");
		const mine = records().filter((n) => JSON.parse(fs.readFileSync(path.join(sDir, n), "utf8")).session === "sess-h4");
		expect(mine.length).toBe(1);
		expect(JSON.parse(fs.readFileSync(path.join(sDir, mine[0]), "utf8"))).toMatchObject({ session: "sess-h4", jobs: [] });
		await a.end("quit");
		expect(records().filter((n) => n === mine[0])).toEqual([]);
	}, 120_000);

	test("review C1 H5: a record marked adoptedBy a start with no record (pi died between the writes) is checked as a leftover: its gone owner's job is stopped", async () => {
		const a = await instance();
		const b = await instance();
		await a.begin("sess-h5");
		await a.run("sleep 78 >/dev/null 2>&1 &", "f1");
		const [p] = a.jobPids();
		pids.add(p);
		const [rec] = records().filter((n) => JSON.parse(fs.readFileSync(path.join(sDir, n), "utf8")).session === "sess-h5");
		const file = path.join(sDir, rec);
		fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, "utf8")), owner: { pid: process.pid, start: "1.000001" }, adoptedBy: `${rec.slice(0, 8)}-deadbeef` }));
		await b.begin("sess-h5-b");
		for (let i = 0; i < 40 && alive(p); i++) await Bun.sleep(50);
		expect(alive(p)).toBe(false);
		await b.end("quit");
		await a.end("quit");
	}, 120_000);

	test("review C1 M1: a quit right after a reload's session_start (before adoption ran) still stops the adopted job", async () => {
		const a = await instance();
		await a.begin("sess-m1");
		await a.run("sleep 82 >/dev/null 2>&1 &", "q1");
		const [p] = a.jobPids();
		pids.add(p);
		await a.end("reload");
		await a.startRaw("sess-m1");
		await a.end("quit");
		for (let i = 0; i < 40 && alive(p); i++) await Bun.sleep(50);
		expect(alive(p)).toBe(false);
		expect(markerDirs()).toEqual([]);
	}, 120_000);

	test("G1 test 10: /guard off while a job runs, then session end: the job stops", async () => {
		const a = await instance();
		await a.begin("sess-10");
		await a.run("sleep 79 >/dev/null 2>&1 &", "x1");
		const [p] = a.jobPids();
		pids.add(p);
		await a.guard("off", true);
		expect(alive(p)).toBe(true);
		await a.end("quit");
		expect(alive(p)).toBe(false);
		expect(a.log("jobs-end")).toMatchObject([{ reason: "shutdown", stopped: ["j1"], left: [] }]);
		expect(markerDirs()).toEqual([]);
	}, 120_000);

	test("G1 test 11: the relay exits while a job runs: the markers stay, /guard jobs still lists it, session end stops it", async () => {
		const a = await instance();
		await a.begin("sess-11");
		await a.run("sleep 80 >/dev/null 2>&1 &", "y1");
		const [p] = a.jobPids();
		pids.add(p);
		const [rec] = records().filter((n) => JSON.parse(fs.readFileSync(path.join(sDir, n), "utf8")).session === "sess-11");
		const name = rec.slice(0, -".jobs".length);
		const relay = JSON.parse(fs.readFileSync(path.join(sDir, `${name}.owner`), "utf8")).relay as number;
		expect(relay).toBeGreaterThan(1);
		process.kill(relay, "SIGKILL");
		for (let i = 0; i < 100 && !(await a.guard("boundary")).includes("the door relay exited"); i++) await Bun.sleep(50);
		expect(await a.guard("boundary")).toContain("the door relay exited");
		expect(fs.existsSync(path.join(home, ".local/state/pi-guard-run", name))).toBe(true);
		expect(await a.guard("jobs")).toContain("  j1  sleep 80");
		expect(alive(p)).toBe(true);
		await a.end("quit");
		expect(alive(p)).toBe(false);
		expect(a.log("jobs-end").at(-1)).toMatchObject({ stopped: ["j1"], left: [] });
	}, 120_000);

	test("G1 test 12: an owner whose --alive exits 2 is unknown: its job is neither stopped nor swept", async () => {
		const a = await instance();
		const b = await instance();
		await a.begin("sess-12");
		await a.run("sleep 81 >/dev/null 2>&1 &", "z1");
		const [p] = a.jobPids();
		pids.add(p);
		const [rec] = records().filter((n) => JSON.parse(fs.readFileSync(path.join(sDir, n), "utf8")).session === "sess-12");
		const name = rec.slice(0, -".jobs".length);
		const runs = path.join(home, ".local/state/pi-guard-run", name);
		const past = new Date(Date.now() - 10 * 60_000);
		for (const f of [path.join(sDir, rec), path.join(sDir, `${name}.owner`), runs]) fs.utimesSync(f, past, past);
		fault.aliveCode = 2;
		await b.begin("sess-12-b");
		delete fault.aliveCode;
		expect(alive(p)).toBe(true);
		expect(fs.existsSync(path.join(sDir, rec))).toBe(true);
		expect(fs.existsSync(runs)).toBe(true);
		expect(await b.guard("jobs")).toContain(`${name} (pi ${process.pid}, owner unknown)`);
		expect(await b.guard(`stop ${name}:j1`)).toContain("belongs to a session that may still run");
		expect(b.log("job").filter((d) => d.event === "stopped")).toEqual([]);
		await b.end("quit");
		await a.end("quit");
		expect(alive(p)).toBe(false);
	}, 120_000);

	test("plan Task 7.2: /guard box off refuses a job as at aeb7e07, and the view says why", async () => {
		const a = await instance();
		await a.begin("sess-boxoff");
		await a.guard("box off");
		const r = await a.gate("sleep 5 &", "bo1");
		expect(r?.block).toBe(true);
		expect(r?.reason).toStartWith("■ refused by pi-guard (unsupervised job): starts a background job");
		expect(await a.guard("boundary")).toContain("jobs: off (box off)");
		await a.end("quit");
	}, 120_000);

	test("review C1 H1 (plan Task 7 G1): /guard stop <name>:j1 of a gone owner's leftover the automatic stop left running stops j1 only; its sibling j2 runs on", async () => {
		const a = await instance();
		const b = await instance();
		await a.begin("sess-h1");
		await a.run("sleep 71 >/dev/null 2>&1 &", "h1");
		await a.run("sleep 72 >/dev/null 2>&1 &", "h2");
		const [p1, p2] = a.jobPids();
		pids.add(p1);
		pids.add(p2);
		const [rec] = records().filter((n) => JSON.parse(fs.readFileSync(path.join(sDir, n), "utf8")).session === "sess-h1");
		const name = rec.slice(0, -".jobs".length);
		const file = path.join(sDir, rec);
		fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, "utf8")), owner: { pid: process.pid, start: "1.000001" } }));
		fault.stopLeaves = true;
		await b.begin("sess-h1-b");
		delete fault.stopLeaves;
		expect([p1, p2].filter(alive)).toEqual([p1, p2]);
		expect(await b.guard("jobs")).toContain(`${name} (pi ${process.pid}, owner gone, still running)`);
		expect(await b.guard(`stop ${name}:j1`)).toBe(`pi-guard: stopped ${name}:j1`);
		for (let i = 0; i < 40 && alive(p1); i++) await Bun.sleep(50);
		expect(alive(p1)).toBe(false);
		expect(alive(p2)).toBe(true);
		expect(await b.guard(`stop ${name}:j2`)).toBe(`pi-guard: stopped ${name}:j2`);
		for (let i = 0; i < 40 && alive(p2); i++) await Bun.sleep(50);
		expect(alive(p2)).toBe(false);
		await b.end("quit");
	}, 120_000);

	test("review C1 M7: /guard stop j1 whose marker is gone never says stopped; it names why and the job stays listed", async () => {
		const a = await instance();
		await a.begin("sess-m7");
		await a.run("sleep 73 >/dev/null 2>&1 &", "n1");
		const [p] = a.jobPids();
		pids.add(p);
		const d = path.join(home, ".local/state/pi-guard-run");
		const marker = fs.readdirSync(d).flatMap((s) => (s === "control" ? [] : fs.readdirSync(path.join(d, s)).filter((r) => r.startsWith("n1-")).map((r) => path.join(d, s, r))))[0];
		fs.rmSync(marker, { recursive: true, force: true });
		expect(await a.guard("stop j1")).toBe("pi-guard: j1 cannot be stopped by itself (its marker is gone); it stops when the session ends");
		expect(alive(p)).toBe(true);
		expect(await a.guard("jobs")).toContain("  j1  sleep 73");
		await a.end("quit");
		expect(alive(p)).toBe(false);
	}, 120_000);


	/** The walk of the job a call left (its run id starts with the call id); its roots include the repo. */
	const jobWalk = (callId: string) => {
		const d = path.join(home, ".pi/agent/pi-guard/box");
		const n = fs.readdirSync(d).find((f) => f.startsWith(`${callId}-`) && f.endsWith(".walk"));
		if (!n) throw new Error(`no walk for ${callId}`);
		const file = path.join(d, n);
		expect((JSON.parse(fs.readFileSync(file, "utf8")) as { roots: string[] }).roots).toContain(root);
		return file;
	};

	test("review C1 M4: a gone owner whose job survived the stop keeps its walk pending; once /guard stop ends that job the walk settles", async () => {
		const a = await instance();
		const b = await instance();
		await a.begin("sess-m4");
		await a.run("touch a.txt; sleep 83 >/dev/null 2>&1 &", "m4a");
		const [p] = a.jobPids();
		pids.add(p);
		const walk = jobWalk("m4a");
		const [rec] = records().filter((n) => JSON.parse(fs.readFileSync(path.join(sDir, n), "utf8")).session === "sess-m4");
		const name = rec.slice(0, -".jobs".length);
		const gone = { pid: process.pid, start: "1.000001" };
		const file = path.join(sDir, rec);
		fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, "utf8")), owner: gone }));
		fs.writeFileSync(walk, JSON.stringify({ ...JSON.parse(fs.readFileSync(walk, "utf8")), owner: gone }));
		fault.stopLeaves = true;
		await b.begin("sess-m4-b");
		delete fault.stopLeaves;
		expect(alive(p)).toBe(true);
		for (let i = 0; i < 40 && !b.notes.join("\n").includes("could not be stopped"); i++) await Bun.sleep(50);
		await Bun.sleep(500);
		// The job still runs and may still write: its walk is not settled and closed under it.
		expect(fs.existsSync(walk)).toBe(true);
		const planted = path.join(root, "setup.py");
		fs.writeFileSync(planted, "x\n");
		const said = await b.guard(`stop ${name}:j1`);
		expect(said).toContain(`pi-guard: stopped ${name}:j1`);
		expect(said).toContain("an earlier sandboxed run did not finish; settled what it left: put");
		for (let i = 0; i < 40 && fs.existsSync(walk); i++) await Bun.sleep(50);
		expect(alive(p)).toBe(false);
		expect(fs.existsSync(walk)).toBe(false);
		expect(fs.existsSync(planted)).toBe(false);
		await a.end("quit");
		await b.end("quit");
	}, 120_000);

	test("review C1 M5: a session answer for an exact path given after the job started is in the job's window: the granted file a later boxed call writes stays", async () => {
		const granted = path.join(root, "Makefile");
		try {
			const a = await instance();
			await a.begin("sess-m5");
			await a.run("touch a.txt; sleep 85 >/dev/null 2>&1 &", "m5a");
			pids.add(a.jobPids()[0]);
			const walk = jobWalk("m5a");
			expect((JSON.parse(fs.readFileSync(walk, "utf8")) as { allowExact?: string[] }).allowExact ?? []).not.toContain(granted);
			// A card's session answer for the exact path, given after the job started; a reload replays it (and adopts j1).
			a.entries.push({ type: "custom", customType: "pi-guard", data: { type: "answer", key: `protected:${granted}`, kind: "protected", path: granted, scope: "session", undo: true, root, at: new Date().toISOString() } });
			await a.end("reload");
			await a.begin("sess-m5");
			expect(await a.guard("jobs")).toContain("  j1  ");
			expect(await a.guard("boundary")).toContain(granted);
			const out = await a.run("echo all: > Makefile", "m5b");
			expect(out).not.toContain("while job j1 ran");
			expect(fs.readFileSync(granted, "utf8")).toBe("all:\n");
			await a.end("quit");
		} finally {
			fs.rmSync(granted, { force: true });
		}
	}, 120_000);

	test("review C1 M6: the job checks at a result finish before a waiting sibling is released; two results never check at once", async () => {
		const a = await instance();
		await a.begin("sess-m6");
		await a.run("touch a.txt; sleep 86 >/dev/null 2>&1 &", "m6a");
		pids.add(a.jobPids()[0]);
		jobWalk("m6a");
		const box = path.join(home, ".pi/agent/pi-guard/box");
		const goNow = () => fs.readdirSync(box).some((f) => f.endsWith(".go"));
		const c1 = await a.call("touch a.txt", "m6c1");
		const c2 = await a.call("touch a.txt", "m6c2");
		expect(goNow()).toBe(false);
		await Bun.spawn(["/bin/bash", "-c", c1.input.command], { cwd: root, env: { PATH: "/usr/bin:/bin", HOME: home }, stdout: "ignore", stderr: "ignore" }).exited;
		const seen: boolean[] = [];
		fault.onScan = () => seen.push(goNow());
		await a.deliver("bash", "m6c1", c1.input);
		delete fault.onScan;
		expect(seen.length).toBeGreaterThan(0);
		expect(seen).not.toContain(true);
		expect(goNow()).toBe(true);
		await Bun.spawn(["/bin/bash", "-c", c2.input.command], { cwd: root, env: { PATH: "/usr/bin:/bin", HOME: home }, stdout: "ignore", stderr: "ignore" }).exited;
		await a.deliver("bash", "m6c2", c2.input);
		fault.scanDelay = 200;
		scans.most = 0;
		await Promise.all([a.deliver("read", "m6r1", { path: "a.txt" }), a.deliver("read", "m6r2", { path: "a.txt" })]);
		expect(scans.most).toBe(1);
		await a.end("quit");
	}, 120_000);

	test("plan Task 7.1: python3 -m http.server through the extension: /guard boundary and /guard jobs list j1, a request is answered, /guard stop j1 stops it, and nothing answers after", async () => {
		const probe = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
		const port = probe.port;
		probe.stop(true);
		const a = await instance();
		await a.begin("sess-71");
		const out = await a.run(`python3 -m http.server ${port} --bind 127.0.0.1 >/dev/null 2>&1 &`, "h71");
		for (const p of a.jobPids()) pids.add(p);
		expect(out).toContain("this call left a job running in the sandbox: j1 (");
		expect(await a.guard("boundary")).toContain("j1");
		expect(await a.guard("jobs")).toContain(`  j1  python3 -m http.server ${port}`);
		const get = () => fetch(`http://127.0.0.1:${port}/`).then((x) => x.status, (e: Error) => e.message);
		let first: number | string = "";
		for (let i = 0; i < 60 && first !== 200; i++) {
			first = await get();
			if (first !== 200) await Bun.sleep(100);
		}
		expect(first).toBe(200);
		expect(await a.guard("stop j1")).toBe("pi-guard: stopped j1");
		expect(await get()).not.toBe(200);
		expect(a.jobPids().filter(alive)).toEqual([]);
		await a.end("quit");
	}, 120_000);

	test("no scan or stop ever named a marker that did not exist", () => {
		expect(missing).toEqual([]);
	});
});

describe("plan Task 7.2: no C compiler (the door cannot be built): jobs are off and refused as at aeb7e07", () => {
	test("a job is refused, the view says the door is off, and no guard-door mode ever runs", async () => {
		const n = calls.length;
		const a = await instance({ build: async () => ({ ok: false, why: "no C compiler (xcrun clang not found)" }) });
		await a.startRaw("sess-nocc");
		for (let i = 0; i < 100 && !(await a.guard("boundary")).includes("no C compiler"); i++) await Bun.sleep(20);
		const r = await a.gate("sleep 5 &", "nc1");
		expect(r?.block).toBe(true);
		expect(r?.reason).toStartWith("■ refused by pi-guard (unsupervised job): starts a background job");
		expect(await a.guard("boundary")).toMatch(/jobs: off \([^)]*no C compiler/);
		await a.end("quit");
		expect(calls.length).toBe(n);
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
describe.if(!!compiler)("T24 P3.2 Task 11: door jobs through the extension (real guard-door, sandbox-exec, forker)", () => {
	const forker = buildFixture("forker") ?? "";
	const selfbox = buildFixture("selfbox") ?? "";
	const once = (t: string) => (t.includes("as a job outside the box") ? "Once" : undefined);
	/** The door job's processes, as its record lists them after a check. */
	const recordPids = () => records().flatMap((n) => (JSON.parse(fs.readFileSync(path.join(sDir, n), "utf8")).jobs as { kind: string; procs: { pid: number }[] }[]).filter((j) => j.kind === "door").flatMap((j) => j.procs.map((p) => p.pid)));
	test("7: one card, d1 started; /guard jobs and /guard boundary (outside the box) list it, /guard keep never does; session end stops it by its own control and logs it (V39)", async () => {
		const a = await instance({ select: once });
		const recBefore = records();
		const dirsBefore = markerDirs();
		await a.begin("sess-dj");
		const out = await a.runAll(`guard-door --job ${forker} 60`, "dj1");
		expect(out).toContain("pi-guard: door job d1 started (pid ");
		expect(a.log("wall-card").flatMap((d) => d.cards as { kind?: string }[]).filter((c) => c.kind === "door-job").length).toBe(1);
		await a.deliver("read", "dj2", { path: "a.txt" });
		const p = recordPids();
		for (const x of p) pids.add(x);
		expect(p.length).toBeGreaterThan(0);
		expect(await a.guard("jobs")).toMatch(/\n {2}d1 {2}\/\S+ {2}forker \d+ {2}since /);
		expect(await a.guard("boundary")).toContain("outside the box: door jobs d1  ");
		expect(await a.guard("keep")).not.toContain(forker);
		// A second door job: its own card again (never a standing or session answer).
		await a.runAll(`guard-door --job ${forker} 61`, "dj3");
		expect(a.log("wall-card").flatMap((d) => d.cards as { kind?: string }[]).filter((c) => c.kind === "door-job").length).toBe(2);
		await a.deliver("read", "dj4", { path: "a.txt" });
		for (const x of recordPids()) pids.add(x);
		await a.end("quit");
		expect([...pids].filter(alive)).toEqual([]);
		expect(a.log("job").filter((d) => d.event === "start").map((d) => [d.id, d.kind])).toEqual([["d1", "door"], ["d2", "door"]]);
		expect(a.log("job").filter((d) => d.event === "stopped").map((d) => d.id).sort()).toEqual(["d1", "d2"]);
		expect(a.log("jobs-end")).toMatchObject([{ reason: "shutdown", left: [] }]);
		expect(records()).toEqual(recBefore);
		expect(markerDirs()).toEqual(dirsBefore);
		// Every door-job scan or stop named its own control, never the session's.
		const control = path.join(home, ".local/state/pi-guard-run", "control");
		expect(calls.filter((c) => (c[0] === "--scan" ? c[2] : c[0] === "--stop" ? c[3] : undefined)?.includes("/.dj-") && (c[0] === "--scan" ? c[1] : c[2]) === control)).toEqual([]);
	}, 120_000);
	test("V33: No refuses the door job and the same call again with no card; exit 71 of a self-sandboxing program is told at the next result and the job closed", async () => {
		const a = await instance({ select: (t) => (t.includes("as a job outside the box") ? (t.includes("selfbox") ? "Once" : "No") : undefined) });
		await a.begin("sess-dj-no");
		expect(await a.runAll(`guard-door --job ${forker} 62`, "n1")).toContain("as a door job; it did not start");
		expect(await a.runAll(`guard-door --job ${forker} 62`, "n2")).toContain("not asked again");
		expect(a.log("wall-card").flatMap((d) => d.cards as { kind?: string }[]).filter((c) => c.kind === "door-job").length).toBe(1);
		const n3 = await a.runAll(`guard-door --job ${selfbox}`, "n3");
		await Bun.sleep(1200);
		const n4 = await a.deliver("read", "n4", { path: "a.txt" });
		expect(n3).toContain("door job d1 started");
		// Told once, at the first result after its exit (here usually the call's own).
		expect(`${n3}\n${n4}`.split("pi-guard: selfbox cannot run under the allow-all profile (it puts itself in a sandbox); refused as a job").length - 1).toBe(1);
		expect(await a.guard("jobs")).not.toContain("  d1  ");
		// Its end is logged once, by the exit-71 check or by the scan of its own result, whichever came first.
		expect(a.log("job").filter((d) => d.id === "d1").map((d) => d.event)).toEqual(["start", "end"]);
		await a.end("quit");
	}, 120_000);
	test("a gone owner's leftover door job is stopped at the next start and listed as <name>:d1", async () => {
		const a = await instance({ select: once });
		const b = await instance();
		await a.begin("sess-dj-k9");
		await a.runAll(`guard-door --job ${forker} 63`, "k1");
		await a.deliver("read", "k2", { path: "a.txt" });
		const p = recordPids();
		for (const x of p) pids.add(x);
		expect(p.length).toBeGreaterThan(0);
		const [rec] = records().filter((n) => JSON.parse(fs.readFileSync(path.join(sDir, n), "utf8")).session === "sess-dj-k9");
		const name = rec.slice(0, -".jobs".length);
		const file = path.join(sDir, rec);
		fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, "utf8")), owner: { pid: process.pid, start: "1.000001" } }));
		await b.begin("sess-dj-next");
		expect(p.filter(alive)).toEqual([]);
		expect(await b.guard("jobs")).toContain(`    ${name}:d1  ${forker.slice(0, 60)}`);
		expect(await b.guard("jobs")).toContain(`  ${name} (pi ${process.pid}, owner gone, stopped)`);
		await a.end("quit");
		await b.end("quit");
	}, 120_000);
});
