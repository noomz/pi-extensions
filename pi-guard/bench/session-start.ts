/**
 * Time pi-guard's session_start handler (T22 perf base). Drives the given build's createGuard with a fake pi, a fixture
 * home and git repo under the system temp dir, sandbox on with a fake seatbelt-named backend, and prints p50 and p95 ms
 * of 30 session_start calls.
 *   bun bench/session-start.ts <pi-guard dir> [--standing N] [--answers N] [--protected N] [--ready]
 * --standing N first writes N standing folder answers for the fixture repo into the fixture home's
 * .pi/agent/pi-guard/standing.json (a build that does not read the file ignores it). --answers N puts N session answer
 * entries (P1.4) for folders outside the repo on the branch each session_start replays (a build before P1.4 ignores them);
 * --protected N adds N session answers for exact .github paths inside the repo (each check reads the repo's git paths).
 * --ready times session_start through the box set-up (/guard box on awaits it): from P1.4 fixes, answers replay then.
 * --doors [cold] (T23): each session ends with session_shutdown, so a build with doors stops its relay. Warm (default):
 * the door binary is built once before the timed runs; cold: the fixture home's door bin/ is emptied before each start.
 * A build without doors ignores both.
 * --tool read (T23): after one session_start, times the tool_call handler for an admitted built-in read of a file in
 * the repo (200 calls) instead of session_start.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const dir = process.argv[2];
if (!dir) throw new Error("usage: bun bench/session-start.ts <pi-guard dir> [--standing N]");
const at = process.argv.indexOf("--standing");
const standing = at > 0 ? Number(process.argv[at + 1]) : 0;
const atAnswers = process.argv.indexOf("--answers");
const answers = atAnswers > 0 ? Number(process.argv[atAnswers + 1]) : 0;
const atProtected = process.argv.indexOf("--protected");
const protectedN = atProtected > 0 ? Number(process.argv[atProtected + 1]) : 0;
const ready = process.argv.includes("--ready");
const atDoors = process.argv.indexOf("--doors");
const doors = atDoors > 0 ? (process.argv[atDoors + 1] === "cold" ? "cold" : "warm") : undefined;
const atTool = process.argv.indexOf("--tool");
const tool = atTool > 0 ? process.argv[atTool + 1] : undefined;
if (tool !== undefined && tool !== "read") throw new Error("--tool takes: read");
const RUNS = 30;

// --doors: a short home, so the door socket path fits sun_path (a home under os.tmpdir() turns doors off).
const home = fs.realpathSync(fs.mkdtempSync(doors ? "/private/tmp/pgsb-" : path.join(os.tmpdir(), "pi-guard-start-bench-")));
const root = path.join(home, "proj");
fs.mkdirSync(root, { recursive: true });
fs.writeFileSync(path.join(root, "a.txt"), "a\n");
execFileSync("git", ["init", "-q", "."], { cwd: root });
// os.homedir() ignores HOME on macOS: the build's own lookups must land in the fixture home too.
(os as { homedir: () => string }).homedir = () => home;
const agent = path.join(home, ".pi", "agent");
fs.mkdirSync(path.join(agent, "pi-guard"), { recursive: true });
fs.writeFileSync(path.join(agent, "pi-guard.json"), JSON.stringify({ sandbox: "on" }));
if (standing > 0) {
	const items = Array.from({ length: standing }, (_, i) => ({ kind: "folder", path: path.join(root, `kept-${i}`), at: 0 }));
	fs.writeFileSync(path.join(agent, "pi-guard", "standing.json"), JSON.stringify({ v: 1, project: { [root]: items } }));
}
const vol = path.join(home, "vol");
const scratch = { mount: vol, dev: fs.statSync(home).dev, writable: path.join(vol, "w"), tmp: path.join(vol, "w/tmp"), cache: path.join(vol, "w/cache"), bin: path.join(vol, "bin") };
for (const d of [scratch.tmp, scratch.cache, scratch.bin]) fs.mkdirSync(d, { recursive: true });

type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;
const handlers = new Map<string, Handler>();
const commands = new Map<string, { handler: (args: string, ctx: unknown) => Promise<void> }>();
const entries: unknown[] = [];
const BUILTIN = ["read", "grep", "find", "ls", "bash", "edit", "write"].map((name) => ({ name, sourceInfo: { path: `builtin:${name}`, source: "builtin", scope: "user", origin: "top-level" } }));
const pi = {
	on: (name: string, h: Handler) => void handlers.set(name, h),
	registerCommand: (name: string, c: { handler: (args: string, ctx: unknown) => Promise<void> }) => void commands.set(name, c),
	registerToolRenderer: () => {},
	getAllTools: () => BUILTIN,
	exec: async () => ({ code: 1, stdout: "", stderr: "" }),
	appendEntry: (customType: string, data: unknown) => void entries.push({ type: "custom", customType, data }),
};
const theme = { fg: (_c: string, s: string) => s, bold: (s: string) => s, bg: (_c: string, s: string) => s, inverse: (s: string) => s };
const ctx = {
	cwd: root,
	hasUI: true,
	mode: "tui",
	isProjectTrusted: () => true,
	sessionManager: { getBranch: () => entries, getSessionId: () => sessionId },
	modelRegistry: { findOfType: () => undefined },
	signal: undefined,
	ui: { theme, notify: () => {}, setStatus: () => {}, input: async () => undefined, select: async () => undefined, confirm: async () => false, custom: async () => undefined },
};
const fake = {
	name: "seatbelt",
	available: () => true,
	wrap: (command: string) => ({ command, cleanup: () => {}, mode: "in-place" }),
	walls: () => [],
	selfTest: async () => ({ ok: true, detail: "fake" }),
};

const mod = await import(path.resolve(dir, "extensions/guard.ts"));
mod.createGuard(pi, { home, box: fake, scratch: async () => scratch });
const start = handlers.get("session_start");
if (!start) throw new Error("no session_start handler");
const shutdown = handlers.get("session_shutdown");
let sessionId = "bench-0";
const doorBin = path.join(home, ".local", "state", "pi-guard", "bin");
const ms: number[] = [];
const label = `${standing ? ` --standing ${standing}` : ""}${answers ? ` --answers ${answers}` : ""}${protectedN ? ` --protected ${protectedN}` : ""}${ready ? " --ready" : ""}${doors ? ` --doors ${doors}` : ""}`;
try {
	if (doors === "warm") {
		// One session builds the door binary; the timed starts then find it.
		await start({}, ctx);
		const until = Date.now() + 60_000;
		while (Date.now() < until && !(fs.existsSync(doorBin) && fs.readdirSync(doorBin).some((d) => fs.existsSync(path.join(doorBin, d, "guard-door"))))) await new Promise((r) => setTimeout(r, 50));
		await shutdown?.({}, ctx);
	}
	if (tool === "read") {
		await start({}, ctx);
		const call = handlers.get("tool_call");
		if (!call) throw new Error("no tool_call handler");
		const file = path.join(root, "a.txt");
		for (let i = 0; i < 20; i++) await call({ toolName: "read", toolCallId: `warm-${i}`, input: { path: file } }, ctx);
		for (let i = 0; i < 200; i++) {
			const t = performance.now();
			await call({ toolName: "read", toolCallId: `read-${i}`, input: { path: file } }, ctx);
			ms.push(performance.now() - t);
		}
		await shutdown?.({}, ctx);
	}
	for (let i = 0; i < (tool ? 0 : RUNS); i++) {
		sessionId = `bench-${i + 1}`;
		if (doors === "cold") fs.rmSync(doorBin, { recursive: true, force: true });
		entries.length = 0;
		for (let j = 0; j < answers; j++) {
			const p = path.join(home, "vms", `vm-${j}`);
			entries.push({ type: "custom", customType: "pi-guard", data: { type: "answer", key: `folder:${p}`, kind: "folder", path: p, scope: "session", undo: false, root, at: "" } });
		}
		for (let j = 0; j < protectedN; j++) {
			const p = path.join(root, `sub-${j}`, ".github");
			entries.push({ type: "custom", customType: "pi-guard", data: { type: "answer", key: `protected:${p}`, kind: "protected", path: p, scope: "session", undo: true, root, at: "" } });
		}
		const t = performance.now();
		await start({}, ctx);
		if (ready) await commands.get("guard")?.handler("box on", ctx);
		ms.push(performance.now() - t);
		// Let the background set-up (scratch, self-test) settle before the next start.
		await new Promise((r) => setTimeout(r, 30));
		if (doors) await shutdown?.({}, ctx);
	}
} finally {
	fs.rmSync(home, { recursive: true, force: true });
}
ms.sort((a, b) => a - b);
const q = (p: number) => ms[Math.min(ms.length - 1, Math.ceil(p * ms.length) - 1)].toFixed(1);
console.log(`${tool ? `tool_call ${tool}` : "session_start"} ${path.resolve(dir)}${label}: n=${ms.length} p50 ${q(0.5)} ms p95 ${q(0.95)} ms`);
