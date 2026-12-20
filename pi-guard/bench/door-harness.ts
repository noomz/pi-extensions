/**
 * T23 P2.1 door harness: the unit-level fallback when pi cannot run (plan "Live harness"). Starts the real relay and the
 * compiled client under the real sandbox-exec with seatbeltProfile output, drives DoorServer with a scripted card
 * answerer instead of pi, and prints one line per scenario: <name> pass|fail <detail>. Exits non-zero on any fail.
 *   bun bench/door-harness.ts [--only <name>]
 * Scenarios: helper-once, unboxed-refused, other-session-refused, other-run-refused, quiet-long-run, no-compiler, relay-eof.
 */
import fs from "node:fs";
import path from "node:path";
import { outsideReason } from "../src/box/boxable.ts";
import { buildPolicy } from "../src/box/policy.ts";
import { seatbeltProfile } from "../src/box/seatbelt.ts";
import { prepare } from "../src/decide.ts";
import { buildDoor, execRunner, findCompiler, NO_COMPILER, type Runner } from "../src/door/build.ts";
import { doorPlaces, markerOf } from "../src/door/places.ts";
import { type DoorAnswer, type DoorRecord, DoorServer, resolveOnHost } from "../src/door/server.ts";
import type { DoorCtx } from "../src/door/verdict.ts";

const at = process.argv.indexOf("--only");
const only = at > 0 ? process.argv[at + 1] : undefined;
if (process.platform !== "darwin" || !(await findCompiler(execRunner))) {
	console.log(`door-harness: skipped (${process.platform !== "darwin" ? "not macOS" : "no C compiler"})`);
	process.exit(0);
}

// Short: the socket path must fit sun_path. The policy has no scratch dirs, so nothing under it is box-writable.
const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgdh-"));
const home = path.join(top, "h");
const root = path.join(home, "proj");
fs.mkdirSync(root, { recursive: true });
const env = { root, home, cdpath: false, scratch: [] as string[] };
const places = doorPlaces(env, "harness-session");
const other = doorPlaces(env, "other-session");
const RUN = "toolu_h1-11111111";
const OTHER_RUN = "toolu_h2-22222222";
const results: [string, boolean, string][] = [];
const want = (name: string) => !only || only === name;

const built = await buildDoor(places);
if (!built.ok) {
	console.log(`door-harness: build failed: ${built.why}`);
	process.exit(1);
}
for (const m of [markerOf(places, RUN), markerOf(places, OTHER_RUN), markerOf(other, RUN)]) {
	fs.mkdirSync(path.dirname(m), { recursive: true });
	fs.writeFileSync(m, "");
}
const asked: string[][] = [];
const records: DoorRecord[] = [];
const ctx = (): DoorCtx => ({
	env,
	boundary: { folders: [{ path: root, undo: true, from: "start" }] },
	rules: [],
	marked: false,
	answers: new Map(),
	refused: new Set(),
	inflight: new Set([RUN, OTHER_RUN]),
	resolve: (p) => resolveOnHost(p, process.env.PATH, () => false),
	exists: (p) => fs.existsSync(p),
});
const server = new DoorServer({ binary: built.path, places, hooks: { ctx, ask: async (card): Promise<DoorAnswer> => (asked.push(card.argv), "once"), record: (_r, rec) => void records.push(rec) } });
if (!(await server.start())) {
	console.log("door-harness: the relay did not start");
	process.exit(1);
}
const profileOf = (p: typeof places, run: string) => {
	const file = path.join(top, `${run}-${path.basename(p.markers)}.sb`);
	const policy = { ...buildPolicy(env, { caches: false, processEnv: {} }), door: { socket: places.socket, marker: markerOf(p, run), markerRoot: path.dirname(p.markers), shims: places.shims, waitMs: 5000 } };
	fs.writeFileSync(file, seatbeltProfile(policy, `PG-${run}`));
	return file;
};
const run = async (argv: string[], runId: string) => {
	const p = Bun.spawn(argv, { cwd: root, env: { PATH: `${places.shims}:/usr/bin:/bin`, PI_GUARD_DOOR: places.socket, PI_GUARD_RUN: runId, PI_GUARD_DOOR_WAIT_MS: "5000" }, stdout: "pipe", stderr: "pipe" });
	const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
	return { out, err, code };
};
const boxed = (p: typeof places, runId: string, cmd: string) => ["/usr/bin/sandbox-exec", "-f", profileOf(p, runId), "/bin/bash", "-c", cmd];

try {
	if (want("helper-once")) {
		const r = await run(boxed(places, RUN, "ps aux"), RUN);
		const rows = r.out.trimEnd().split("\n").length - 1;
		const host = Bun.spawnSync(["/bin/ps", "-ax"]).stdout.toString().trimEnd().split("\n").length - 1;
		const p1 = await run(boxed(places, RUN, "ps -p 1 -o pid=,comm="), RUN);
		const ok = r.code === 0 && Math.abs(rows - host) <= Math.max(20, host / 20) && p1.code === 0 && /^1 \S*launchd/.test(p1.out.trim()) && asked.length === 2;
		results.push(["helper-once", ok, `ps aux: exit ${r.code}, ${rows} rows (host ps -ax: ${host}); ps -p 1: ${JSON.stringify(p1.out.trim())}; cards ${asked.length}`]);
	}
	if (want("unboxed-refused")) {
		const before = records.length + asked.length;
		const r = await run([path.join(places.shims, "ps")], RUN);
		const nc = Bun.spawnSync(["/usr/bin/nc", "-w", "1", "-U", places.socket], { stdin: Buffer.from(`${RUN} cHM=\n`) });
		const ok = r.code === 126 && nc.stdout.toString().includes("x 126") && records.length + asked.length === before;
		results.push(["unboxed-refused", ok, `exit ${r.code}: ${r.err.trim()}`]);
	}
	if (want("other-session-refused")) {
		const before = records.length + asked.length;
		const r = await run(boxed(other, RUN, "ps"), RUN);
		results.push(["other-session-refused", r.code === 126 && records.length + asked.length === before, `exit ${r.code}`]);
	}
	if (want("other-run-refused")) {
		const before = records.length + asked.length;
		const r = await run(boxed(places, RUN, "ps"), OTHER_RUN);
		results.push(["other-run-refused", r.code === 126 && records.length + asked.length === before, `exit ${r.code}`]);
	}
	if (want("quiet-long-run")) {
		// Review F8c: its own server whose helper is silent for 1 s, with the client's wait between frames at 200 ms.
		const quiet = doorPlaces(env, "quiet-session");
		const QRUN = "toolu_h3-33333333";
		const qm = markerOf(quiet, QRUN);
		fs.mkdirSync(path.dirname(qm), { recursive: true });
		fs.writeFileSync(qm, "");
		const qs = new DoorServer({
			binary: built.path,
			places: quiet,
			hooks: { ctx: () => ({ ...ctx(), inflight: new Set([QRUN]) }), ask: async (): Promise<DoorAnswer> => "once" },
			helper: async () => (await Bun.sleep(1000), { stdout: "  101     1   101 me       S       01:02:03 /usr/bin/quiet\n", stderr: "", code: 0 }),
		});
		try {
			if (!(await qs.start())) throw new Error("the quiet relay did not start");
			const sb = path.join(top, "quiet.sb");
			fs.writeFileSync(sb, seatbeltProfile({ ...buildPolicy(env, { caches: false, processEnv: {} }), door: { socket: quiet.socket, marker: qm, markerRoot: path.dirname(quiet.markers), shims: quiet.shims, waitMs: 200 } }, `PG-${QRUN}`));
			const p = Bun.spawn(["/usr/bin/sandbox-exec", "-f", sb, path.join(quiet.shims, "ps"), "-p", "101", "-o", "pid="], { cwd: root, env: { PATH: "/usr/bin:/bin", PI_GUARD_DOOR: quiet.socket, PI_GUARD_RUN: QRUN, PI_GUARD_DOOR_WAIT_MS: "200" }, stdout: "pipe", stderr: "pipe" });
			const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
			results.push(["quiet-long-run", code === 0 && out.trim() === "101", `exit ${code} (75 would be the wait), out ${JSON.stringify(out.trim())}${err ? `, err ${JSON.stringify(err.trim())}` : ""}`]);
		} finally {
			qs.stop();
		}
	}
	if (want("no-compiler")) {
		const fake: Runner = async (cmd) => (cmd === "/usr/bin/xcode-select" ? { code: 2, stdout: "", stderr: "" } : { code: 0, stdout: "", stderr: "" });
		const b = await buildDoor(doorPlaces(env, "no-cc"), fake);
		const prep = prepare({ tool: "bash", input: { command: "ps aux" } }, { env, cwd: root });
		const route = outsideReason({ decision: "allow", stage: "rule", subjects: [], envelope: false } as never, prep, env, root, undefined);
		const ok = !b.ok && b.why === NO_COMPILER && route === "host-only";
		results.push(["no-compiler", ok, `build ${b.ok ? "ok" : b.why}; ps without doors: ${route}`]);
	}
	if (want("relay-eof")) {
		const t = performance.now();
		server.stop();
		while (fs.existsSync(places.socket) && performance.now() - t < 1000) await Bun.sleep(10);
		const ms = performance.now() - t;
		results.push(["relay-eof", !fs.existsSync(places.socket), `socket gone in ${ms.toFixed(0)} ms`]);
	}
} finally {
	server.stop();
	fs.rmSync(top, { recursive: true, force: true });
}
for (const [name, ok, detail] of results) console.log(`${name} ${ok ? "pass" : "fail"} ${detail}`);
process.exit(results.every(([, ok]) => ok) ? 0 : 1);
