/**
 * Door round trip (T23 P2.1 perf). Prints min, median and max ms of 40 boxed runs under the real sandbox-exec, with a
 * profile from seatbeltProfile (door included) over a short fixture home:
 *   base   a boxed /usr/bin/true (what every boxed call pays anyway)
 *   door   the compiled client (as ps, through the session's link) calling the real relay and DoorServer, whose card is
 *          answered once by a script and whose program is a no-op standing in for /usr/bin/true (the bench's fake helper)
 * and the door's own cost: door median minus base median. Gate (roadmap, proposed): under 10 ms.
 *   bun bench/door-rtt.ts [--plain]
 * --plain (T23 P2.3, review F15a): the door call is a plain door (guard-door true): its card answered once by the script,
 * then the real /usr/bin/true spawned on the host, no shell, through the plain door's own path.
 */
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { buildPolicy } from "../src/box/policy.ts";
import { seatbeltProfile } from "../src/box/seatbelt.ts";
import { buildDoor, execRunner, findCompiler } from "../src/door/build.ts";
import { doorPlaces, markerOf } from "../src/door/places.ts";
import { DoorServer } from "../src/door/server.ts";
import type { DoorCtx } from "../src/door/verdict.ts";

const RUNS = 40;
const PLAIN = process.argv.includes("--plain");
if (process.platform !== "darwin" || !(await findCompiler(execRunner))) {
	console.log(`door-rtt: skipped (${process.platform !== "darwin" ? "needs macOS sandbox-exec" : "no C compiler"})`);
	process.exit(0);
}
// Short: the socket path must fit sun_path. No scratch dirs in the policy, so nothing under it is box-writable.
const home = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgrtt-"));
const root = path.join(home, "proj");
fs.mkdirSync(root, { recursive: true });
const stats = (ms: number[]) => {
	const s = [...ms].sort((a, b) => a - b);
	return { min: s[0], median: s[Math.floor(s.length / 2)], max: s[s.length - 1] };
};
const fmt = (x: { min: number; median: number; max: number }) => `min ${x.min.toFixed(2)} median ${x.median.toFixed(2)} max ${x.max.toFixed(2)} ms`;
let server: DoorServer | undefined;
try {
	const env = { root, home, cdpath: false, scratch: [] as string[] };
	const places = doorPlaces(env, "rtt-session");
	const built = await buildDoor(places);
	if (!built.ok) throw new Error(built.why);
	const RUN = "toolu_rtt-00000000";
	const marker = markerOf(places, RUN);
	fs.mkdirSync(path.dirname(marker), { recursive: true });
	fs.writeFileSync(marker, "");
	const ctx = (): DoorCtx => ({ env, boundary: { folders: [] }, rules: [], marked: false, answers: new Map(), refused: new Set(), inflight: new Set([RUN]), resolve: (p) => (p === "true" ? "/usr/bin/true" : "/bin/ps"), exists: () => false });
	server = new DoorServer({ binary: built.path, places, hooks: { ctx, ask: async () => "once" }, helper: async () => ({ stdout: "", stderr: "", code: 0 }) });
	if (!(await server.start())) throw new Error("the relay did not start");
	const policy = { ...buildPolicy(env, { caches: false, processEnv: {} }), door: { socket: places.socket, marker, markerRoot: path.dirname(places.markers), shims: places.shims, waitMs: 5000 } };
	const profile = path.join(home, "rtt.sb");
	fs.writeFileSync(profile, seatbeltProfile(policy));
	const envVars = { PATH: "/usr/bin:/bin", PI_GUARD_DOOR: places.socket, PI_GUARD_RUN: RUN, PI_GUARD_DOOR_WAIT_MS: "5000" };
	const syncBoxed = (argv: string[]) => {
		const t = performance.now();
		const r = spawnSync("/usr/bin/sandbox-exec", ["-f", profile, ...argv], { cwd: root, stdio: "ignore", env: envVars });
		if (r.status !== 0) throw new Error(`boxed ${argv.join(" ")} exited ${r.status}`);
		return performance.now() - t;
	};
	// The door answers from this process's event loop: the boxed client is awaited, never run synchronously.
	const asyncBoxed = async (argv: string[]) => {
		const t = performance.now();
		const p = Bun.spawn(["/usr/bin/sandbox-exec", "-f", profile, ...argv], { cwd: root, stdio: ["ignore", "ignore", "ignore"], env: envVars });
		const code = await p.exited;
		if (code !== 0) throw new Error(`boxed ${argv.join(" ")} exited ${code}`);
		return performance.now() - t;
	};
	for (let i = 0; i < 5; i++) syncBoxed(["/usr/bin/true"]);
	const base = stats(Array.from({ length: RUNS }, () => syncBoxed(["/usr/bin/true"])));
	const asyncBase: number[] = [];
	for (let i = 0; i < 5; i++) await asyncBoxed(["/usr/bin/true"]);
	for (let i = 0; i < RUNS; i++) asyncBase.push(await asyncBoxed(["/usr/bin/true"]));
	const ps = PLAIN ? [built.path, "true"] : [path.join(places.shims, "ps")];
	for (let i = 0; i < 5; i++) await asyncBoxed(ps);
	const doorMs: number[] = [];
	for (let i = 0; i < RUNS; i++) doorMs.push(await asyncBoxed(ps));
	const door = stats(doorMs);
	const ab = stats(asyncBase);
	console.log(`door-rtt base (boxed /usr/bin/true): n=${RUNS} ${fmt(base)}`);
	console.log(`door-rtt base, spawned as the door runs are: n=${RUNS} ${fmt(ab)}`);
	console.log(`door-rtt door${PLAIN ? " --plain (guard-door true: plain card answered once, /usr/bin/true run on the host)" : " (boxed client, relay, DoorServer, card answered once)"}: n=${RUNS} ${fmt(door)}`);
	const cost = door.median - ab.median;
	console.log(`door-rtt door minus base (median): ${cost.toFixed(2)} ms (gate < 10 ms: ${cost < 10 ? "pass" : "fail"})`);
	if (cost >= 10) process.exitCode = 1;
} finally {
	server?.stop();
	fs.rmSync(home, { recursive: true, force: true });
}
