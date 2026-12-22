/**
 * Job scan cost (T24, SPEC-boundary I.job, OQ12). Prints the user pid count, then the median and p95 ms of 20 runs of
 * `guard-door --scan <control> <marker>...` with 1 and with 10 markers (regular 0400 files in a temp folder, no process
 * flagged). What every boxed call pays with jobs on is the 1-marker scan on top of bench/door-rtt.ts's boxed /usr/bin/true.
 * A build with no --scan (the step 3 base) prints that and the pid count only.
 * T24 P3.2 (Task 12 step 6): then one door job (forker under doorJobProfile, its own control) and one box job (forker under
 * a session-box profile) running together: the time of one check as checkJobs makes it (one scan per control group).
 *   bun bench/job-scan.ts
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { buildDoor, execRunner, findCompiler } from "../src/door/build.ts";
import { doorJobFiles, doorJobProfile } from "../src/door/job.ts";
import { doorJobDir, doorPlaces, jobMarkerOf, markerOf } from "../src/door/places.ts";
import { jobGroups, jobRunOf, scanGroups, stopGroups, type Job } from "../src/box/jobs.ts";
import { buildFixture } from "../test/fixtures/jobs/build.ts";

const RUNS = 20;
if (process.platform !== "darwin" || !(await findCompiler(execRunner))) {
	console.log(`job-scan: skipped (${process.platform !== "darwin" ? "needs macOS" : "no C compiler"})`);
	process.exit(0);
}
const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgjs-"));
const pct = (ms: number[], p: number) => [...ms].sort((a, b) => a - b)[Math.min(ms.length - 1, Math.floor(ms.length * p))];
try {
	const pids = spawnSync("/bin/ps", ["-U", String(process.getuid?.() ?? ""), "-o", "pid="], { encoding: "utf8" }).stdout.split("\n").filter(Boolean).length;
	console.log(`user pids: ${pids}`);
	const built = await buildDoor(doorPlaces({ home: top }, "bench"));
	if (!built.ok) throw new Error(built.why);
	const control = path.join(top, "control");
	fs.writeFileSync(control, "");
	const markers = Array.from({ length: 10 }, (_, i) => {
		const m = path.join(top, `m${i}`, "probe");
		fs.mkdirSync(path.dirname(m));
		fs.writeFileSync(m, "", { mode: 0o400 });
		return m;
	});
	const probe = spawnSync(built.path, ["--scan", control, markers[0]], { encoding: "utf8" });
	if (probe.status !== 0) {
		console.log(`job-scan: this build has no --scan (exit ${probe.status})`);
		process.exit(0);
	}
	for (const n of [1, 10]) {
		const ms: number[] = [];
		for (let i = 0; i < RUNS; i++) {
			const t = performance.now();
			const r = spawnSync(built.path, ["--scan", control, ...markers.slice(0, n)]);
			ms.push(performance.now() - t);
			if (r.status !== 0) throw new Error(`--scan exited ${r.status}`);
		}
		console.log(`scan ${n} marker${n > 1 ? "s" : ""}: median ${pct(ms, 0.5).toFixed(2)} p95 ${pct(ms, 0.95).toFixed(2)} ms`);
	}
	const forker = buildFixture("forker");
	if (!forker) console.log("one door job + one box job: skipped (forker did not build)");
	else {
		const places = doorPlaces({ home: top }, "bench-jobs", "0000beef");
		const root = path.dirname(places.markers);
		fs.mkdirSync(places.markers, { recursive: true });
		fs.writeFileSync(places.control, "");
		const session = jobMarkerOf(places);
		const runMarker = markerOf(places, "toolu_b-1");
		for (const m of [session, runMarker]) {
			fs.mkdirSync(path.dirname(m), { recursive: true });
			fs.writeFileSync(m, "", { mode: 0o400 });
		}
		const dj = doorJobFiles(doorJobDir(places, 1));
		fs.mkdirSync(dj.dir);
		fs.writeFileSync(dj.marker, "", { mode: 0o400 });
		fs.writeFileSync(dj.control, "");
		fs.writeFileSync(dj.profile, doorJobProfile(root, dj.marker, "d1", []));
		const boxSb = path.join(top, "box.sb");
		fs.writeFileSync(boxSb, `(version 1)\n(allow default)\n(deny file-write* (subpath "${root}"))\n(allow file-write-data (literal "${runMarker}"))\n(allow file-write-data (literal "${session}"))\n`);
		for (const sb of [dj.profile, boxSb]) spawnSync("/usr/bin/sandbox-exec", ["-f", sb, forker, "60"], { stdio: "ignore" });
		const jobs: Job[] = [
			{ id: "j1", kind: "box", runId: "toolu_b-1", command: "forker 60 &", startedAt: "", marker: runMarker, control: places.control, procs: [], walkFile: "" },
			{ id: "d1", kind: "door", runId: "toolu_b-1", command: "forker 60", startedAt: "", marker: dj.marker, control: dj.control, procs: [], walkFile: "" },
		];
		const run = jobRunOf(built.path);
		const groups = jobGroups(jobs, places.control, [session]);
		try {
			await new Promise((r) => setTimeout(r, 200));
			const ms: number[] = [];
			let found = new Map<string, unknown[]>();
			for (let i = 0; i < RUNS; i++) {
				const t = performance.now();
				found = await scanGroups(run, groups);
				ms.push(performance.now() - t);
			}
			const hits = [runMarker, dj.marker].map((m) => found.get(m)?.length ?? 0);
			console.log(`one door job + one box job (${groups.length} scans, hits box ${hits[0]} door ${hits[1]}): median ${pct(ms, 0.5).toFixed(2)} p95 ${pct(ms, 0.95).toFixed(2)} ms (gate 100 ms: ${pct(ms, 0.95) <= 100 && hits.every((h) => h > 0) ? "pass" : "fail"})`);
		} finally {
			await stopGroups(run, groups, 500).catch(() => undefined);
		}
	}
} finally {
	fs.rmSync(top, { recursive: true, force: true });
}
