/**
 * SPEC-boundary I.keep (T22, P1.4): loads one pi-guard build (argv[2]) over a fixture home and session branch, with or
 * without (argv[3]: "with" | "without") the new state of P1.4: ~/.pi/agent/pi-guard/standing.json and session "answer"
 * entries; and of T23 P2.1: a "door" entry, a wall-card entry whose card has a kind, and the door's home and marker home;
 * and of T23 P2.5: an "admit" key in ~/.pi/agent/pi-guard.json; and of T23 P2.2: "door-answer" entries (a machine, an
 * exact built-in call, a refusal), a wall-card answer "machine", door records answered "local" and "pin", and a door
 * place's owner record. Prints JSON: whether session_start completed, the /guard list text, that build's logEntries of the branch,
 * and the warnings shown. Run by test/standing.test.ts with an earlier commit's tree.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const [dir, mode] = process.argv.slice(2); // mode: "with" | "without" | "jobs"
const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-old-build-")));
const root = path.join(home, "proj");
fs.mkdirSync(root, { recursive: true });
execFileSync("git", ["init", "-q", "."], { cwd: root });
(os as { homedir: () => string }).homedir = () => home;
const agent = path.join(home, ".pi", "agent");
fs.mkdirSync(path.join(agent, "pi-guard"), { recursive: true });
fs.writeFileSync(path.join(agent, "pi-guard.json"), JSON.stringify({ sandbox: "on", rules: ["bun test"] }));
// G-P1.4-12: a saved rule in rules.json, the file beside standing.json, loads unchanged with it present.
fs.writeFileSync(path.join(agent, "pi-guard", "rules.json"), JSON.stringify({ rules: [{ rule: { effect: "allow", tool: "edit", pathGlob: `${root}/docs/**` } }] }));
const entries: unknown[] = [{ type: "custom", customType: "pi-guard", data: { v: 1, toolCallId: "t1", tool: "bash", stage: "rule", outcome: "allow", ms: 1 } }];
if (mode === "with") {
	fs.writeFileSync(path.join(agent, "pi-guard.json"), JSON.stringify({ sandbox: "on", rules: ["bun test"], admit: [{ tool: "ask_user", pkg: "pi-ask-user", source: "npm:pi-ask-user", scope: "user", origin: "package", path: "npm/node_modules/pi-ask-user/index.ts", role: "plain" }] }));
	fs.writeFileSync(path.join(agent, "pi-guard", "standing.json"), JSON.stringify({ v: 1, project: { [root]: [{ kind: "folder", path: path.join(home, "kept"), at: "2026-12-20T00:00:00Z" }] } }));
	entries.push(
		{ type: "custom", customType: "pi-guard", data: { type: "boundary", folders: [{ path: root, undo: true, from: "start" }], off: false, at: "2026-12-20T00:00:00Z" } },
		{ type: "custom", customType: "pi-guard", data: { type: "answer", key: `protected:${root}/.github`, kind: "protected", path: `${root}/.github`, scope: "session", undo: true, at: "2026-12-20T00:00:00Z" } },
		{ type: "custom", customType: "pi-guard", data: { type: "answer", key: `folder:${home}/vms/a`, kind: "folder", path: `${home}/vms/a`, scope: "refused", undo: false, at: "2026-12-20T00:00:00Z" } },
		// T23 P2.1: a door call of t1 and a helper card of a call with no entry (a build that merges cards by call id ignores it).
		{ type: "custom", customType: "pi-guard", data: { type: "door", toolCallId: "t1", door: { program: "ps", args: ["aux"], answer: "once", exit: 0, ms: 3 } } },
		{ type: "custom", customType: "pi-guard", data: { type: "wall-card", toolCallId: "t-door", cards: [{ key: "helper", text: "door", answer: "once", kind: "helper" }] } },
		// T23 P2.2: door answers, a machine card answer, local and pin door records.
		{ type: "custom", customType: "pi-guard", data: { type: "door-answer", key: "machine:omarchy-ts", kind: "machine", machine: "omarchy-ts", scope: "session", root, at: "2026-12-20T00:00:00Z" } },
		{ type: "custom", customType: "pi-guard", data: { type: "door-answer", key: 'builtin:["git","fetch","origin"]', kind: "builtin", argv: ["git", "fetch", "origin"], scope: "session", root, at: "2026-12-20T00:00:00Z" } },
		{ type: "custom", customType: "pi-guard", data: { type: "door-answer", key: "push", kind: "other", scope: "refused", root, at: "2026-12-20T00:00:00Z" } },
		{ type: "custom", customType: "pi-guard", data: { type: "wall-card", toolCallId: "t-door", cards: [{ key: 'builtin:["ssh","omarchy-ts","uptime"]', text: "door", answer: "machine", kind: "builtin" }] } },
		{ type: "custom", customType: "pi-guard", data: { type: "door", toolCallId: "t1", door: { program: "git", args: ["status"], answer: "local", exit: 0, ms: 1 } } },
		{ type: "custom", customType: "pi-guard", data: { type: "door", toolCallId: "t1", door: { program: "ssh", args: ["vm1", "uptime"], answer: "pin", exit: 0, ms: 9 } } },
		// T23 P2.4: a socket answer entry and a socket card's door-per-call answer.
		{ type: "custom", customType: "pi-guard", data: { type: "answer", key: "socket:/private/tmp/pg-live/s.sock", kind: "socket", path: "/private/tmp/pg-live/s.sock", scope: "session", undo: false, root, at: "2026-12-20T00:00:00Z" } },
		{ type: "custom", customType: "pi-guard", data: { type: "wall-card", toolCallId: "t-door", cards: [{ key: "socket:/private/tmp/x.sock", text: "socket", answer: "door", kind: "socket" }] } },
	);
	for (const d of [".local/state/pi-guard/bin/0123456789abcdef", ".local/state/pi-guard/s", ".local/state/pi-guard/p/abcd1234", ".local/state/pi-guard-run/abcd1234/r1"]) fs.mkdirSync(path.join(home, d), { recursive: true });
	fs.writeFileSync(path.join(home, ".local/state/pi-guard-run/control"), "");
	fs.writeFileSync(path.join(home, ".local/state/pi-guard/s/abcd1234-00000000.owner"), JSON.stringify({ pid: 1 }));
}
// T24 (review G1 test 14): "jobs" writes only P3.1's new state, for builds that know every earlier kind.
if (mode === "with" || mode === "jobs") {
	for (const d of [".local/state/pi-guard/s", ".local/state/pi-guard-run"]) fs.mkdirSync(path.join(home, d), { recursive: true });
	fs.writeFileSync(path.join(home, ".local/state/pi-guard-run/control"), "");
	// T24 (D9, review G1 F9.1): an owner record with a start time, a job record and the session's job marker folder.
	fs.writeFileSync(path.join(home, ".local/state/pi-guard/s/abcd1234-11111111.owner"), JSON.stringify({ pid: 1, start: "1700000000.000001", relay: 2 }));
	fs.writeFileSync(path.join(home, ".local/state/pi-guard/s/abcd1234-11111111.jobs"), JSON.stringify({ session: "s", name: "abcd1234-11111111", owner: { pid: 1, start: "1700000000.000001" }, markers: path.join(home, ".local/state/pi-guard-run/abcd1234-11111111"), control: path.join(home, ".local/state/pi-guard-run/control"), sessionMarkers: [], jobs: [{ id: "j1", kind: "box", runId: "r1", command: "sleep 9 &", startedAt: "2026-12-21T00:00:00Z", marker: "/nonexistent/probe", control: "/nonexistent/control", procs: [], walkFile: "/nonexistent.walk" }, { id: "d1", kind: "door", runId: "r1", command: "/opt/x/forker 60", startedAt: "2026-12-21T00:00:00Z", marker: path.join(home, ".local/state/pi-guard-run/abcd1234-11111111/.dj-1/probe"), control: path.join(home, ".local/state/pi-guard-run/abcd1234-11111111/.dj-1/control"), procs: [], walkFile: "" }], at: "2026-12-21T00:00:00Z" }));
	fs.mkdirSync(path.join(home, ".local/state/pi-guard-run/abcd1234-11111111/.job"), { recursive: true });
	// T24 P3.2: a door job's own folder (marker, control, profile).
	fs.mkdirSync(path.join(home, ".local/state/pi-guard-run/abcd1234-11111111/.dj-1"), { recursive: true });
	for (const f of ["probe", "control", "profile.sb"]) fs.writeFileSync(path.join(home, ".local/state/pi-guard-run/abcd1234-11111111/.dj-1", f), "");
	// T24 (review G1 test 14): a job's run marker probe, a pending walk with an owner, and the new log entries (job,
	// jobs-end, a box-result with jobScan and jobWalls) of a call with no gate entry.
	fs.mkdirSync(path.join(home, ".local/state/pi-guard-run/abcd1234-11111111/r1"), { recursive: true });
	fs.writeFileSync(path.join(home, ".local/state/pi-guard-run/abcd1234-11111111/r1/.job"), "", { mode: 0o400 });
	fs.mkdirSync(path.join(agent, "pi-guard", "box"), { recursive: true });
	fs.writeFileSync(path.join(agent, "pi-guard", "box", "r1.walk"), JSON.stringify({ roots: [root], places: [], restore: [], before: [{ root, rels: [] }], allowExact: [], owner: { pid: 1, start: "1700000000.000001" } }));
	entries.push(
		{ type: "custom", customType: "pi-guard", data: { type: "job", event: "start", id: "j1", kind: "box", runId: "r1", command: "sleep 9 &", pids: [123], at: "2026-12-21T00:00:00Z" } },
		{ type: "custom", customType: "pi-guard", data: { type: "box-result", toolCallId: "t-job", walls: [], held: [], conflicts: [], tampered: false, jobScan: "failed", jobWalls: [{ kind: "other", text: "job j1: x" }] } },
		{ type: "custom", customType: "pi-guard", data: { type: "job", event: "stopped", id: "j1", kind: "box", runId: "r1", command: "sleep 9 &", pids: [123], why: "session end", at: "2026-12-21T00:00:01Z" } },
		{ type: "custom", customType: "pi-guard", data: { type: "jobs-end", reason: "quit", stopped: ["j1"], left: [], at: "2026-12-21T00:00:01Z" } },
		// T24 P3.2: a door job's card, its start and its end (with why).
		{ type: "custom", customType: "pi-guard", data: { type: "wall-card", toolCallId: "t-dj", cards: [{ key: 'door-job:["/opt/x/forker","60"]', text: "door job", answer: "once", kind: "door-job" }] } },
		{ type: "custom", customType: "pi-guard", data: { type: "job", event: "start", id: "d1", kind: "door", runId: "r1", command: "/opt/x/forker 60", pids: [124], at: "2026-12-21T00:00:00Z" } },
		{ type: "custom", customType: "pi-guard", data: { type: "job", event: "end", id: "d1", kind: "door", runId: "r1", command: "/opt/x/forker 60", pids: [], why: "pi-guard: forker cannot run under the allow-all profile (it puts itself in a sandbox); refused as a job", at: "2026-12-21T00:00:01Z" } },
	);
}
const vol = path.join(home, "vol");
const scratch = { mount: vol, dev: fs.statSync(home).dev, writable: path.join(vol, "w"), tmp: path.join(vol, "w/tmp"), cache: path.join(vol, "w/cache"), bin: path.join(vol, "bin") };
for (const d of [scratch.tmp, scratch.cache, scratch.bin]) fs.mkdirSync(d, { recursive: true });
type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;
const handlers = new Map<string, Handler>();
const commands = new Map<string, { handler: (args: string, ctx: unknown) => Promise<void> }>();
const BUILTIN = ["read", "grep", "find", "ls", "bash", "edit", "write"].map((name) => ({ name, sourceInfo: { path: `builtin:${name}`, source: "builtin", scope: "user", origin: "top-level" } }));
const pi = {
	on: (name: string, h: Handler) => void handlers.set(name, h),
	registerCommand: (name: string, c: never) => void commands.set(name, c),
	registerToolRenderer: () => {},
	getAllTools: () => BUILTIN,
	exec: async () => ({ code: 1, stdout: "", stderr: "" }),
	appendEntry: (customType: string, data: unknown) => void entries.push({ type: "custom", customType, data }),
};
const notes: { m: string; level?: string }[] = [];
const theme = { fg: (_c: string, s: string) => s, bold: (s: string) => s, bg: (_c: string, s: string) => s, inverse: (s: string) => s };
const ctx = {
	cwd: root,
	hasUI: true,
	mode: "rpc",
	isProjectTrusted: () => true,
	sessionManager: { getBranch: () => entries },
	modelRegistry: { findOfType: () => undefined },
	signal: undefined,
	ui: { theme, notify: (m: string, level?: string) => void notes.push({ m, level }), setStatus: () => {}, input: async () => undefined, select: async () => undefined, confirm: async () => false, custom: async () => undefined },
};
const fake = { name: "seatbelt", available: () => true, wrap: (command: string) => ({ command, cleanup: () => {}, mode: "in-place" }), walls: () => [], selfTest: async () => ({ ok: true, detail: "fake" }) };
const out: Record<string, unknown> = {};
try {
	const mod = await import(path.resolve(dir, "extensions/guard.ts"));
	mod.createGuard(pi, { home, box: fake, scratch: async () => scratch });
	await handlers.get("session_start")?.({}, ctx);
	out.started = true;
	const warnings = notes.filter((n) => n.level === "warning" || n.level === "error").map((n) => n.m);
	notes.length = 0;
	await commands.get("guard")?.handler("list", ctx);
	const { logEntries } = await import(path.resolve(dir, "src/log.ts"));
	const norm = (s: string) => s.split(home).join("~");
	out.list = notes.map((n) => norm(n.m));
	out.warnings = warnings.map(norm);
	out.logEntries = logEntries(entries);
} catch (err) {
	out.error = String(err instanceof Error ? (err.stack ?? err.message) : err);
} finally {
	// G-P1.4-12: the box set-up (walks, scratch, self-test) runs on after session_start; let it settle before the home goes.
	await new Promise((r) => setTimeout(r, 200));
	fs.rmSync(home, { recursive: true, force: true });
}
console.log(JSON.stringify(out));
