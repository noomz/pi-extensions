/**
 * Job scan cost (T24, SPEC-boundary I.job, OQ12). Prints the user pid count, then the median and p95 ms of 20 runs of
 * `guard-door --scan <control> <marker>...` with 1 and with 10 markers (regular 0400 files in a temp folder, no process
 * flagged). What every boxed call pays with jobs on is the 1-marker scan on top of bench/door-rtt.ts's boxed /usr/bin/true.
 * A build with no --scan (the step 3 base) prints that and the pid count only.
 *   bun bench/job-scan.ts
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { buildDoor, execRunner, findCompiler } from "../src/door/build.ts";
import { doorPlaces } from "../src/door/places.ts";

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
} finally {
	fs.rmSync(top, { recursive: true, force: true });
}
