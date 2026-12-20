/**
 * Door round trip (T23 P2.1 perf). Prints min, median and max ms of 40 boxed runs under the real sandbox-exec, with a
 * profile from seatbeltProfile over a fixture home:
 *   base   a boxed /usr/bin/true (what every boxed call pays anyway)
 * Task 5 adds the door: the compiled client calling a door that answers once, minus the base.
 *   bun bench/door-rtt.ts
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildPolicy } from "../src/box/policy.ts";
import { seatbeltProfile } from "../src/box/seatbelt.ts";

const RUNS = 40;
if (process.platform !== "darwin") {
	console.log("door-rtt: skipped (needs macOS sandbox-exec)");
	process.exit(0);
}
const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-door-rtt-")));
const root = path.join(home, "proj");
fs.mkdirSync(root, { recursive: true });
const stats = (ms: number[]) => {
	const s = [...ms].sort((a, b) => a - b);
	return { min: s[0], median: s[Math.floor(s.length / 2)], max: s[s.length - 1] };
};
const fmt = (x: { min: number; median: number; max: number }) => `min ${x.min.toFixed(2)} median ${x.median.toFixed(2)} max ${x.max.toFixed(2)} ms`;
try {
	const policy = buildPolicy({ root, home, cdpath: false }, { caches: false, processEnv: {} });
	const profile = path.join(home, "rtt.sb");
	fs.writeFileSync(profile, seatbeltProfile(policy));
	const boxed = (argv: string[]) => {
		const t = performance.now();
		const r = spawnSync("/usr/bin/sandbox-exec", ["-f", profile, ...argv], { cwd: root, stdio: "ignore" });
		if (r.status !== 0) throw new Error(`boxed ${argv.join(" ")} exited ${r.status}`);
		return performance.now() - t;
	};
	for (let i = 0; i < 5; i++) boxed(["/usr/bin/true"]);
	const base = stats(Array.from({ length: RUNS }, () => boxed(["/usr/bin/true"])));
	console.log(`door-rtt base (boxed /usr/bin/true): n=${RUNS} ${fmt(base)}`);
} finally {
	fs.rmSync(home, { recursive: true, force: true });
}
