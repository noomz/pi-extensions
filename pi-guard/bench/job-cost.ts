/**
 * End-to-end cost of a boxed call (T24 Task 8.5, review: measured whole, not summed). Loads one tree's guard (argv[2],
 * default this tree) on a stub pi over a temp home, with the real Seatbelt backend, the real door build and guard-door,
 * and times each call from tool_call through the sandboxed run to tool_result and tool_execution_end. Prints min, median
 * and max ms of 40 calls of `true` (after 5 warm-ups), each checked to have run boxed.
 *   bun bench/job-cost.ts [tree] [--job]
 * --job: one job runs during the calls (`touch a.txt; sleep 600 >/dev/null 2>&1 &`, so its walk covers the repo): every
 * call then pays the job checks at its tool_result. The step 3 base (9c73fae) has no jobs: run it without --job.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const RUNS = 40;
const tree = path.resolve(process.argv[2] && !process.argv[2].startsWith("--") ? process.argv[2] : path.join(import.meta.dir, ".."));
const withJob = process.argv.includes("--job");
if (process.platform !== "darwin") {
	console.log("job-cost: skipped (needs macOS sandbox-exec)");
	process.exit(0);
}
const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgjc-"));
const home = path.join(top, "h");
const root = path.join(home, "proj");
const vol = path.join(top, "vol");
for (const d of [root, vol]) fs.mkdirSync(d, { recursive: true });
fs.writeFileSync(path.join(root, "a.txt"), "a\n");
execFileSync("git", ["init", "-q", "."], { cwd: root });
(os as { homedir: () => string }).homedir = () => home;
fs.mkdirSync(path.join(home, ".pi", "agent"), { recursive: true });
fs.writeFileSync(path.join(home, ".pi", "agent", "pi-guard.json"), JSON.stringify({ sandbox: "on" }));
const stats = (ms: number[]) => {
	const s = [...ms].sort((a, b) => a - b);
	return `min ${s[0].toFixed(2)} median ${s[Math.floor(s.length / 2)].toFixed(2)} max ${s[s.length - 1].toFixed(2)} ms`;
};
type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;
const handlers = new Map<string, Handler>();
const commands = new Map<string, { handler: (args: string, ctx: unknown) => Promise<void> }>();
const entries: { type: "custom"; customType: string; data: Record<string, unknown> }[] = [];
const BUILTIN = ["read", "grep", "find", "ls", "bash", "edit", "write"].map((name) => ({ name, sourceInfo: { path: `builtin:${name}`, source: "builtin", scope: "user", origin: "top-level" } }));
const pi = {
	on: (name: string, h: Handler) => void handlers.set(name, h),
	registerCommand: (name: string, c: never) => void commands.set(name, c),
	registerToolRenderer: () => {},
	getAllTools: () => BUILTIN,
	exec: async () => ({ code: 1, stdout: "", stderr: "" }),
	appendEntry: (customType: string, data: Record<string, unknown>) => void entries.push({ type: "custom", customType, data }),
};
const notes: string[] = [];
const theme = { fg: (_c: string, s: string) => s, bold: (s: string) => s, bg: (_c: string, s: string) => s, inverse: (s: string) => s };
const ctx = {
	cwd: root,
	hasUI: true,
	mode: "tui",
	isProjectTrusted: () => true,
	sessionManager: { getBranch: () => entries, getSessionId: () => "bench" },
	modelRegistry: { findOfType: () => undefined },
	signal: undefined,
	ui: { theme, notify: (m: string) => void notes.push(m), setStatus: () => {}, input: async () => undefined, select: async () => undefined, confirm: async () => false, custom: async () => undefined },
};
const guard = async (args: string) => {
	const before = notes.length;
	await commands.get("guard")?.handler(args, ctx);
	return notes.slice(before).join("\n");
};
let jobPid: number | undefined;
try {
	const { createGuard } = await import(path.join(tree, "extensions/guard.ts"));
	const { createSeatbeltBackend } = await import(path.join(tree, "src/box/seatbelt.ts"));
	const { CheckpointStore } = await import(path.join(tree, "src/checkpoint/store.ts"));
	const backend = { ...createSeatbeltBackend({ profileDir: path.join(top, "profiles") }), selfTest: async () => ({ ok: true, detail: "" }) };
	const scratch = async () => ({ mount: vol, dev: fs.statSync(vol).dev, writable: vol, tmp: vol, cache: vol, bin: vol });
	createGuard(pi, { home, box: backend, scratch, checkpoints: new CheckpointStore(path.join(home, ".pi/agent/pi-guard/checkpoints"), { home }) });
	await handlers.get("session_start")?.({ type: "session_start" }, ctx);
	for (let i = 0; i < 600 && !(await guard("boundary")).includes("ssh, git (built-in)"); i++) await Bun.sleep(50);
	let n = 0;
	const call = async (command: string) => {
		const id = `c${n++}`;
		const t = performance.now();
		const c = { type: "tool_call", toolName: "bash", toolCallId: id, input: { command } };
		const r = (await handlers.get("tool_call")?.(c, ctx)) as { block?: boolean; reason?: string } | undefined;
		if (r?.block) throw new Error(`blocked: ${r.reason}`);
		const p = Bun.spawn(["/bin/bash", "-c", c.input.command], { cwd: root, env: { PATH: "/usr/bin:/bin", HOME: home }, stdout: "pipe", stderr: "pipe" });
		const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
		await handlers.get("tool_result")?.({ type: "tool_result", toolName: "bash", toolCallId: id, input: c.input, content: [{ type: "text", text: out + err }], isError: code !== 0 }, ctx);
		await handlers.get("tool_execution_end")?.({ toolCallId: id, toolName: "bash", durationMs: 1 }, ctx);
		const ms = performance.now() - t;
		const boxed = entries.some((e) => e.data.toolCallId === id && e.data.route === "box");
		return { ms, boxed, id };
	};
	// The first boxed call taints the session: what follows (true) is boxed, as in a session that already ran one.
	const first = await call(withJob ? "touch a.txt; sleep 600 >/dev/null 2>&1 &" : "touch a.txt");
	if (!first.boxed) throw new Error("the first call did not run boxed");
	if (withJob) {
		const start = entries.find((e) => e.data.type === "job" && e.data.event === "start");
		jobPid = (start?.data.pids as number[] | undefined)?.[0];
		if (!jobPid) throw new Error("no job started");
	}
	for (let i = 0; i < 5; i++) await call("true");
	const ms: number[] = [];
	for (let i = 0; i < RUNS; i++) {
		const r = await call("true");
		if (!r.boxed) throw new Error(`${r.id} did not run boxed`);
		ms.push(r.ms);
	}
	if (withJob && !(await guard("jobs")).includes("  j1  ")) throw new Error("the job was not running at the end");
	console.log(`job-cost ${path.basename(path.dirname(tree)) || tree}${withJob ? " one job running" : " no job"}: boxed true per call, n=${RUNS} ${stats(ms)}`);
	await handlers.get("session_shutdown")?.({ type: "session_shutdown", reason: "quit" }, ctx);
} finally {
	if (jobPid)
		try {
			process.kill(jobPid, "SIGKILL");
		} catch {}
	await Bun.sleep(200);
	fs.rmSync(top, { recursive: true, force: true });
}
