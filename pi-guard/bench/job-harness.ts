/**
 * Job harness (T24, SPEC-boundary I.job): the unit-level fallback for the live checks. Runs the real Seatbelt profile,
 * sandbox-exec, the compiled guard-door and the JobTable through startBox, finishBox and checkJobs, with a scripted session,
 * and prints one line per scenario ("ok" or "FAIL: why"). Exits 1 when a scenario fails.
 *   bun bench/job-harness.ts
 * Scenarios: daemon-found (a double-forked daemon is a job), foreground-none (a plain call leaves none), job-ends-itself
 * (a job that exits is closed at the next check), writes-between-calls (a link a job plants is removed at the next
 * check), other-session-ignored (another session's boxed sleeper is never flagged by this session's markers).
 */
import fs from "node:fs";
import path from "node:path";
import { type JobRun, jobRunOf, stopJobs } from "../src/box/jobs.ts";
import { type BoxDeps, checkJobs, finishBox, startBox } from "../src/box/run.ts";
import { createSeatbeltBackend, seatbeltProfile } from "../src/box/seatbelt.ts";
import { BoxState } from "../src/box/state.ts";
import { CheckpointStore } from "../src/checkpoint/store.ts";
import { buildDoor, execRunner, findCompiler } from "../src/door/build.ts";
import { doorPlaces, jobMarkerOf, markerOf } from "../src/door/places.ts";

if (process.platform !== "darwin" || !(await findCompiler(execRunner))) {
	console.log(`job-harness: skipped (${process.platform !== "darwin" ? "needs macOS sandbox-exec" : "no C compiler"})`);
	process.exit(0);
}
const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgjh-"));
const home = path.join(top, "h");
const root = path.join(home, "proj");
const vol = path.join(top, "vol");
for (const d of [root, vol]) fs.mkdirSync(d, { recursive: true });
fs.writeFileSync(path.join(root, "a.txt"), "a\n");
const env = { root, home, cdpath: false };
const places = doorPlaces({ home }, "harness");
const leftover = new Set<number>();
let failed = 0;
let jobRun: JobRun | undefined;
try {
	const built = await buildDoor(places);
	if (!built.ok) throw new Error(built.why);
	jobRun = jobRunOf(built.path);
	fs.mkdirSync(path.dirname(places.markers), { recursive: true });
	fs.writeFileSync(places.control, "");
	const state = new BoxState();
	Object.assign(state, { enabled: true, configured: true, ready: Promise.resolve(true), scratch: { mount: vol, dev: fs.statSync(vol).dev, writable: vol, tmp: vol, cache: vol, bin: vol } });
	state.shell = { ...state.shell, path: "/bin/bash" };
	const base = path.join(home, ".pi/agent/pi-guard/checkpoints");
	const deps: BoxDeps = { backend: createSeatbeltBackend({ profileDir: path.join(top, "profiles") }), store: new CheckpointStore(base, { home }), lockBase: base, boxDir: path.join(top, "box"), state, jobs: () => ({ places }), jobRun };
	let n = 0;
	const call = async (command: string, roots: string[] = []) => {
		const id = `h_${n++}`;
		const s = await startBox(deps, { d: { decision: "allow", stage: "builtin", subjects: [] } as never, command, cwd: root, env, toolCallId: id, follows: false, roots });
		if (!s.ok) throw new Error(s.why);
		await Bun.spawn(["/bin/bash", "-c", s.run.wrapped], { cwd: root, env: { PATH: "/usr/bin:/bin", HOME: home }, stdout: "ignore", stderr: "ignore" }).exited;
		const r = await finishBox(deps, id, s.run, { input: { command: s.run.wrapped }, content: [] }, () => {});
		for (const p of r.job?.procs ?? []) leftover.add(p.pid);
		return r;
	};
	const scenario = async (name: string, f: () => Promise<string | undefined>) => {
		const t = performance.now();
		let why: string | undefined;
		try {
			why = await f();
		} catch (e) {
			why = e instanceof Error ? e.message : String(e);
		}
		if (why) failed++;
		console.log(`${name.padEnd(24)} ${why ? `FAIL: ${why}` : "ok"} (${Math.round(performance.now() - t)} ms)`);
	};
	await scenario("daemon-found", async () => {
		const r = await call(`/bin/sh ${path.join(import.meta.dir, "../test/fixtures/jobs/daemon.sh")}`);
		if (!r.job) return "no job listed";
		if (!r.job.procs.some((p) => p.ppid === 1 && p.comm === "sleep")) return `procs ${JSON.stringify(r.job.procs)}`;
	});
	await scenario("foreground-none", async () => {
		const r = await call("echo hi; sleep 0.2");
		return r.job ? `job ${r.job.id} listed` : undefined;
	});
	await scenario("job-ends-itself", async () => {
		const r = await call("sleep 1 >/dev/null 2>&1 &");
		if (!r.job) return "no job listed";
		await Bun.sleep(1_500);
		const c = await checkJobs(deps);
		if (!c.ended.some((j) => j.id === r.job?.id)) return "not ended at the next check";
		if (fs.existsSync(path.dirname(r.job.marker))) return "marker kept";
	});
	await scenario("writes-between-calls", async () => {
		const r = await call("sleep 20 >/dev/null 2>&1 &", [root]);
		if (!r.job) return "no job listed";
		const link = path.join(root, "planted");
		fs.symlinkSync(vol, link);
		const c = await checkJobs(deps);
		if (fs.lstatSync(link, { throwIfNoEntry: false })) return "link still there";
		if (!c.walls.some((w) => w.kind === "other" && w.text.includes("planted"))) return `walls ${JSON.stringify(c.walls)}`;
	});
	await scenario("other-session-ignored", async () => {
		const other = doorPlaces({ home }, "another-session");
		const m = markerOf(other, "run-x");
		const s = jobMarkerOf(other);
		for (const f of [m, s]) {
			fs.mkdirSync(path.dirname(f), { recursive: true, mode: 0o700 });
			fs.writeFileSync(f, "", { mode: 0o400 });
		}
		const sb = path.join(top, "other.sb");
		fs.writeFileSync(sb, seatbeltProfile({ home, roots: [], project: [], writable: [], readOnly: [], never: [], checkpointRoots: [], shared: [], allowExact: [], hidden: [], hiddenPatterns: [], ipcHidden: [], stripEnv: [], network: "none", jobs: { marker: m, session: s, markerRoot: path.dirname(other.markers) } }, "PG-x"));
		const p = Bun.spawn(["/usr/bin/sandbox-exec", "-f", sb, "/bin/sleep", "20"], { stdout: "ignore", stderr: "ignore" });
		leftover.add(p.pid);
		await Bun.sleep(300);
		const mine = await (jobRun as JobRun)(["--scan", places.control, jobMarkerOf(places)]);
		const theirs = await (jobRun as JobRun)(["--scan", places.control, s]);
		if (mine.stdout.includes(`\t${p.pid}\t`)) return "flagged by this session's marker";
		if (!theirs.stdout.includes(`\t${p.pid}\t`)) return "not flagged by its own session's marker";
	});
	// The session ends: every job of this session stops.
	const left = await stopJobs(jobRun, places.control, [...state.jobs.live().map((j) => j.marker), jobMarkerOf(places)], 500);
	if (left.length) {
		failed++;
		console.log(`session-end              FAIL: left ${left.map((p) => p.pid)}`);
	} else console.log("session-end              ok");
} finally {
	for (const pid of leftover) {
		try {
			process.kill(pid, "SIGKILL");
		} catch {}
	}
	fs.rmSync(top, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);