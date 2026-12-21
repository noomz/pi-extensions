/**
 * T23 P2.1 door harness: the unit-level fallback when pi cannot run (plan "Live harness"). Starts the real relay and the
 * compiled client under the real sandbox-exec with seatbeltProfile output, drives DoorServer with a scripted card
 * answerer instead of pi, and prints one line per scenario: <name> pass|fail <detail>. Exits non-zero on any fail.
 *   bun bench/door-harness.ts [--only <name>]
 * Scenarios: helper-once, unboxed-refused, other-session-refused, other-run-refused, quiet-long-run, no-compiler, relay-eof;
 * P2.2: git-status-local, git-push-twice, ssh-machine, scp-no-door, rsync-local (owner decision 2026-12-20: scp and rsync have no door).
 * P2.3: herdr-plain, own-pane-refused, over-budget, builtin-budget (a fake herdr and ssh on the harness host PATH).
 * P2.4: socket-session (bench/fixtures/unix-dial.c built here, boxed with a mark under the real kernel watch).
 * T24 P3.2: door-job-once, door-job-setuid-refused, door-job-ends-with-session (test/fixtures/jobs/forker.c built here).
 */
import fs from "node:fs";
import path from "node:path";
import { outsideReason } from "../src/box/boxable.ts";
import { BUDGET_BYTES, BUDGET_COMMANDS } from "../src/budget.ts";
import { buildPolicy } from "../src/box/policy.ts";
import { seatbeltProfile } from "../src/box/seatbelt.ts";
import { prepare } from "../src/decide.ts";
import { buildDoor, execRunner, findCompiler, NO_COMPILER, type Runner } from "../src/door/build.ts";
import { doorJobDir, doorPlaces, jobLogOf, jobMarkerOf, markerOf } from "../src/door/places.ts";
import { jobRunOf, scanJobs, stopJobs } from "../src/box/jobs.ts";
import { buildFixture } from "../test/fixtures/jobs/build.ts";
import { type DoorAnswer, type DoorRecord, DoorServer, resolveOnHost } from "../src/door/server.ts";
import type { DoorCtx } from "../src/door/verdict.ts";
import { type BuiltinCtx, readGitConfig } from "../src/door/builtin.ts";
import { gitPreflight } from "../src/box/git-preflight.ts";
import { crossingKey } from "../src/boundary.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { parseCommand } from "../src/parse.ts";
import { q, watchSandboxLog } from "../src/box/seatbelt.ts";
import { recordedOf } from "../src/box/walls.ts";
import { socketAsk } from "../src/box/sockets.ts";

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
	// ---- P2.2: the built-in doors, on their own server with a scripted answerer and the real built-in checks. ----
	const p22 = ["git-status-local", "git-push-twice", "ssh-machine", "scp-no-door", "rsync-local"];
	if (p22.some(want)) {
		const bp = doorPlaces(env, "builtin-session");
		const BRUN = "toolu_h4-44444444";
		const bm = markerOf(bp, BRUN);
		fs.mkdirSync(path.dirname(bm), { recursive: true });
		fs.writeFileSync(bm, "");
		// A fake ssh and scp on the host PATH that print their argv (no network); git and rsync are the real ones.
		const fakebin = path.join(top, "fakebin");
		fs.mkdirSync(fakebin, { recursive: true });
		for (const n of ["ssh", "scp"]) fs.writeFileSync(path.join(fakebin, n), `#!/bin/sh\necho "fake-${n} $*"\n`, { mode: 0o755 });
		const hostPath = `${fakebin}:${process.env.PATH}`;
		const git = (args: string[], cwd = root) => Bun.spawnSync(["git", ...args], { cwd, env: { ...process.env, GIT_AUTHOR_NAME: "h", GIT_AUTHOR_EMAIL: "h@x", GIT_COMMITTER_NAME: "h", GIT_COMMITTER_EMAIL: "h@x" } });
		git(["init", "-q", "-b", "main", "."]);
		fs.writeFileSync(path.join(root, "README.md"), "hi\n");
		git(["add", "README.md"]);
		git(["commit", "-qm", "one"]);
		const bare = path.join(top, "bare.git");
		Bun.spawnSync(["git", "init", "-q", "--bare", bare]);
		git(["remote", "add", "origin", bare]);
		// Door git reads no home or system config and runs no hook (review P2.2 F1, F2), so no host pre-push hook is met.
		fs.mkdirSync(path.join(root, "src"), { recursive: true });
		fs.writeFileSync(path.join(root, "src", "a.txt"), "a\n");
		const cards: string[][] = [];
		const queue: DoorAnswer[] = [];
		const machines = new Set<string>();
		const sessionAnswers = new Map<string, "once" | "session">();
		const bctx = (): BuiltinCtx => ({
			...ctx(),
			inflight: new Set([BRUN]),
			answers: sessionAnswers,
			resolve: (p) => resolveOnHost(p, hostPath, () => false),
			machines,
			sandboxes: [],
			monitor: new TraceMonitor(env),
			preflight: (argv, cwd) => gitPreflight(parseCommand(argv.map(q).join(" "), cwd, env).commands, env, { inflight: 0 }),
			gitConfig: (cwd) => readGitConfig("git", cwd, bp.home),
		});
		const bs = new DoorServer({
			binary: built.path,
			places: bp,
			hooks: {
				ctx: bctx,
				ask: async (card): Promise<DoorAnswer> => (cards.push(card.argv), queue.shift() ?? "once"),
				answered: (card, answer) => {
					if (answer === "machine" && card.machine) machines.add(card.machine);
					if (answer === "session") sessionAnswers.set(card.key, "session");
				},
			},
		});
		try {
			if (!(await bs.start())) throw new Error("the built-in relay did not start");
			const sb = path.join(top, "builtin.sb");
			fs.writeFileSync(sb, seatbeltProfile({ ...buildPolicy(env, { caches: false, processEnv: {} }), door: { socket: bp.socket, marker: bm, markerRoot: path.dirname(bp.markers), shims: bp.shims, waitMs: 5000 } }, `PG-${BRUN}`));
			const brun = async (cmd: string) => {
				const p = Bun.spawn(["/usr/bin/sandbox-exec", "-f", sb, "/bin/bash", "-c", cmd], { cwd: root, env: { PATH: `${bp.shims}:/usr/bin:/bin`, HOME: home, PI_GUARD_DOOR: bp.socket, PI_GUARD_RUN: BRUN, PI_GUARD_DOOR_WAIT_MS: "5000" }, stdout: "pipe", stderr: "pipe" });
				const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
				return { out, err, code };
			};
			if (want("git-status-local")) {
				const n = cards.length;
				const r = await brun("git status --short --branch");
				results.push(["git-status-local", r.code === 0 && r.out.includes("## main") && cards.length === n, `exit ${r.code}, cards ${cards.length - n}, out ${JSON.stringify(r.out.trim().split("\n")[0])}${r.err ? `, err ${JSON.stringify(r.err.trim().slice(0, 160))}` : ""}`]);
			}
			if (want("git-push-twice")) {
				const n = cards.length;
				const a = await brun("git push origin main");
				fs.writeFileSync(path.join(root, "README.md"), "hi again\n");
				git(["commit", "-qam", "two"]);
				const b = await brun("git push origin main");
				const head = Bun.spawnSync(["git", "--git-dir", bare, "rev-parse", "main"]).stdout.toString().trim();
				const local = git(["rev-parse", "HEAD"]).stdout.toString().trim();
				results.push(["git-push-twice", a.code === 0 && b.code === 0 && cards.length - n === 2 && head === local, `exits ${a.code}/${b.code}, cards ${cards.length - n}, bare at HEAD ${head === local}${a.err && a.code ? `, err ${JSON.stringify(a.err.trim().slice(0, 160))}` : ""}`]);
			}
			if (want("ssh-machine")) {
				const n = cards.length;
				queue.push("machine");
				const a = await brun("ssh omarchy-ts uname -a");
				const b = await brun("ssh omarchy-ts uptime");
				const sshCards = cards.length - n;
				// V20: the machine answer never covers scp, which has no door: in the box it meets the walls (no fake-scp ran).
				const c = await brun(`scp ${root}/README.md omarchy-ts:/tmp/`);
				const scpCards = cards.length - n - sshCards;
				results.push(["ssh-machine", a.code === 0 && b.code === 0 && a.out.includes("fake-ssh omarchy-ts uname -a") && b.out.includes("fake-ssh omarchy-ts uptime") && sshCards === 1 && scpCards === 0 && c.code !== 0 && !c.out.includes("fake-scp"), `exits ${a.code}/${b.code}, ssh cards ${sshCards} (1 expected), out ${JSON.stringify(b.out.trim())}; ${crossingKey({ kind: "machine", name: "omarchy-ts" })}; scp after it: ${scpCards} cards, exit ${c.code}`]);
			}
			if (want("scp-no-door")) {
				// Owner decision 2026-12-20: no scp shim; a boxed scp is the real one, in the box, and never reaches the host.
				const n = cards.length;
				machines.add("omarchy-ts");
				const a = await brun(`scp ${root}/README.md omarchy-ts:/tmp/`);
				const shims = fs.readdirSync(bp.shims).sort();
				results.push(["scp-no-door", a.code !== 0 && !a.out.includes("fake-scp") && cards.length === n && !shims.includes("scp") && !shims.includes("rsync"), `exit ${a.code}, cards ${cards.length - n}, shims ${shims.join(" ")}`]);
			}
			if (want("rsync-local")) {
				const n = cards.length;
				const r = await brun(`rsync -a ${root}/src/ ${root}/build/`);
				const ok = r.code === 0 && fs.existsSync(path.join(root, "build", "a.txt")) && cards.length === n;
				results.push(["rsync-local", ok, `exit ${r.code}, cards ${cards.length - n}, copied ${fs.existsSync(path.join(root, "build", "a.txt"))}${r.err ? `, err ${JSON.stringify(r.err.trim().slice(0, 160))}` : ""}`]);
			}
		} finally {
			bs.stop();
		}
	}
	// ---- P2.3: plain doors (herdr) and the budget, on their own server. Never the real herdr: a fake on the host PATH. ----
	const p23 = ["herdr-plain", "own-pane-refused", "over-budget", "builtin-budget"];
	if (p23.some(want)) {
		const pp = doorPlaces(env, "plain-session");
		const PRUN = "toolu_h5-55555555";
		const pm = markerOf(pp, PRUN);
		fs.mkdirSync(path.dirname(pm), { recursive: true });
		fs.writeFileSync(pm, "");
		const PANE = "wH:pH1";
		const fakebin = path.join(top, "fakebin-plain");
		fs.mkdirSync(fakebin, { recursive: true });
		fs.writeFileSync(path.join(fakebin, "herdr"), '#!/bin/sh\necho "fake-herdr $* pane=${HERDR_PANE_ID:-none} sock=${HERDR_SOCKET_PATH:-none}"\n', { mode: 0o755 });
		fs.writeFileSync(path.join(fakebin, "ssh"), '#!/bin/sh\necho "fake-ssh $*"\n', { mode: 0o755 });
		const penv = { PATH: `${fakebin}:/usr/bin:/bin`, HOME: home, HERDR_PANE_ID: PANE, HERDR_SOCKET_PATH: "/tmp/pg-fake-herdr.sock" };
		const cards: string[][] = [];
		const pctx = (): BuiltinCtx => ({
			...ctx(),
			inflight: new Set([PRUN]),
			resolve: (p) => resolveOnHost(p, penv.PATH, () => false),
			ownPane: PANE,
			machines: new Set(),
			sandboxes: [],
			monitor: new TraceMonitor(env),
			preflight: async () => ({ ok: true }),
			gitConfig: () => Promise.reject(new Error("no git here")),
		});
		const ps = new DoorServer({ binary: built.path, places: pp, penv, hooks: { ctx: pctx, ask: async (card): Promise<DoorAnswer> => (cards.push(card.argv), "once") } });
		try {
			if (!(await ps.start())) throw new Error("the plain relay did not start");
			const sb = path.join(top, "plain.sb");
			fs.writeFileSync(sb, seatbeltProfile({ ...buildPolicy(env, { caches: false, processEnv: {} }), door: { socket: pp.socket, marker: pm, markerRoot: path.dirname(pp.markers), shims: pp.shims, waitMs: 5000 } }, `PG-${PRUN}`));
			const prun = async (cmd: string) => {
				const p = Bun.spawn(["/usr/bin/sandbox-exec", "-f", sb, "/bin/bash", "-c", cmd], { cwd: root, env: { PATH: `${pp.shims}:/usr/bin:/bin`, HOME: home, HERDR_PANE_ID: PANE, PI_GUARD_DOOR: pp.socket, PI_GUARD_RUN: PRUN, PI_GUARD_DOOR_WAIT_MS: "5000" }, stdout: "pipe", stderr: "pipe" });
				const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
				return { out, err, code };
			};
			if (want("herdr-plain")) {
				const n = cards.length;
				const a = await prun('herdr pane layout --pane "$HERDR_PANE_ID"');
				const b = await prun("herdr pane list");
				const shown = cards.slice(n).map((c) => c.join(" "));
				const ok = a.code === 0 && b.code === 0 && a.out.includes(`fake-herdr pane layout --pane ${PANE} pane=none sock=/tmp/pg-fake-herdr.sock`) && b.out.includes("fake-herdr pane list pane=none") && shown.length === 2 && shown[0] === `herdr pane layout --pane ${PANE}`;
				results.push(["herdr-plain", ok, `exits ${a.code}/${b.code}, cards ${JSON.stringify(shown)}, out ${JSON.stringify(a.out.trim())}${a.err ? `, err ${JSON.stringify(a.err.trim().slice(0, 160))}` : ""}`]);
			}
			if (want("own-pane-refused")) {
				const n = cards.length;
				const a = await prun('herdr pane send-text "$HERDR_PANE_ID" hi');
				const b = await prun("herdr pane send-keys");
				const ok = a.code === 126 && b.code === 126 && cards.length === n && !a.out.includes("fake-herdr") && !b.out.includes("fake-herdr") && a.err.includes("pi's own pane");
				results.push(["own-pane-refused", ok, `exits ${a.code}/${b.code}, cards ${cards.length - n}, err ${JSON.stringify(a.err.trim())}`]);
			}
			if (want("over-budget")) {
				const n = cards.length;
				const a = await prun(`herdr pane send-text p9 "$(printf 'x%.0s' $(seq ${BUDGET_BYTES + 1}))"`);
				const ok = a.code === 126 && cards.length === n && !a.out.includes("fake-herdr") && a.err.includes(String(BUDGET_BYTES));
				results.push(["over-budget", ok, `exit ${a.code}, cards ${cards.length - n}, err ${JSON.stringify(a.err.trim())}`]);
			}
			if (want("builtin-budget")) {
				const n = cards.length;
				const a = await prun(`ssh h "$(for i in $(seq ${BUDGET_COMMANDS + 1}); do printf 'echo %s; ' $i; done)"`);
				const b = await prun(`ssh h "echo a$(printf '\\342\\200\\256')b"`);
				const ok = a.code === 126 && b.code === 126 && cards.length === n && !a.out.includes("fake-ssh") && !b.out.includes("fake-ssh") && a.err.includes(String(BUDGET_COMMANDS)) && b.err.includes("U+202E");
				results.push(["builtin-budget", ok, `exits ${a.code}/${b.code}, cards ${cards.length - n}, err ${JSON.stringify(a.err.trim())} / ${JSON.stringify(b.err.trim())}`]);
			}
		} finally {
			ps.stop();
		}
	}
	if (want("socket-session")) {
		// T23 P2.4: a boxed dialer meets the socket wall; the kernel record names the socket's real path and carries the run's
		// mark, so the card offers the session; with that one allow the same dialer connects twice; herdr's socket is door only.
		const cc = (await findCompiler(execRunner)) as string;
		const dial = path.join(top, "unix-dial");
		const sdk = Bun.spawnSync(["/usr/bin/xcrun", "--show-sdk-path"]).stdout.toString().trim();
		const built = Bun.spawnSync([cc, "-isysroot", sdk, "-O2", "-Wall", "-o", dial, path.join(import.meta.dir, "fixtures/unix-dial.c")]);
		const sock = path.join(top, "s.sock");
		const srv = Bun.spawn(["/usr/bin/nc", "-lkU", sock], { stdout: "pipe", stderr: "ignore" });
		const heard = new Response(srv.stdout).text();
		try {
			for (let i = 0; i < 50 && !fs.existsSync(sock); i++) await Bun.sleep(20);
			const SRUN = "toolu_h9-99999999";
			const mark = `PG-${SRUN}`;
			const prof = (sockets?: string[]) => {
				const f = path.join(top, `sock-${sockets ? "allow" : "base"}.sb`);
				fs.writeFileSync(f, seatbeltProfile(buildPolicy(env, { caches: false, processEnv: {}, ...(sockets ? { sockets } : {}) }), mark));
				return f;
			};
			// Dialed through /tmp: the kernel names /private/tmp (bench/RESULTS.md, P2.4 Step 0).
			const spelled = sock.replace(/^\/private/, "");
			const boxedDial = (f: string, line: string) => Bun.spawnSync(["/usr/bin/sandbox-exec", "-f", f, dial, spelled, line], { cwd: root }).exitCode;
			const watch = await watchSandboxLog();
			const t0 = Date.now();
			const refused = boxedDial(prof(), "refused");
			const recs = watch ? recordedOf(await watch.collect(800), t0, Date.now(), mark) : [];
			watch?.stop();
			const asks = recs.filter((r) => r.op === "network-outbound").map((r) => socketAsk(r, env, {}, () => undefined));
			const card = asks.find((a) => a && !("told" in a));
			const allowed = card && "path" in card ? prof([card.path]) : undefined;
			const ok1 = allowed ? boxedDial(allowed, "one") : -1;
			const ok2 = allowed ? boxedDial(allowed, "two") : -1;
			await Bun.sleep(200);
			srv.kill();
			const got = await heard;
			const herdr = socketAsk({ op: "network-outbound", target: path.join(home, ".config/herdr/herdr.sock"), process: "unix-dial", attributed: true }, env, {}, () => undefined);
			const ok = built.exitCode === 0 && refused !== 0 && card !== undefined && "path" in card && card.path === sock && card.session && ok1 === 0 && ok2 === 0 && got === "one\ntwo\n" && !!herdr && !("told" in herdr) && !herdr.session;
			results.push(["socket-session", ok, `build ${built.exitCode}; boxed dial without allow exit ${refused}; records ${JSON.stringify(recs.filter((r) => r.op === "network-outbound").map((r) => [r.target, r.attributed]))}; card ${JSON.stringify(card)}; with the allow exits ${ok1}/${ok2}, server heard ${JSON.stringify(got)}; herdr socket session offered: ${herdr && !("told" in herdr) ? herdr.session : "n/a"}`]);
		} finally {
			srv.kill();
		}
	}
	// T24 P3.2 (Task 11 step 4): door jobs at their own server: one card and a start under the job's own profile; a setuid
	// program refused before any card; the session's end (its stop by the job's own control) leaves nothing.
	if (want("door-job-once") || want("door-job-setuid-refused") || want("door-job-ends-with-session")) {
		const forker = buildFixture("forker");
		const jp = doorPlaces(env, "job-session");
		const JRUN = "toolu_h7-77777777";
		const jm = markerOf(jp, JRUN);
		fs.mkdirSync(path.dirname(jm), { recursive: true });
		fs.writeFileSync(jm, "");
		const jobCards: string[][] = [];
		const startedJobs: { id: string; marker: string; control: string }[] = [];
		let n = 0;
		const js = new DoorServer({
			binary: built.path,
			places: jp,
			penv: { PATH: "/usr/bin:/bin", HOME: home },
			hooks: { ctx: () => ({ ...ctx(), inflight: new Set([JRUN]) }), ask: async (card): Promise<DoorAnswer> => (jobCards.push(card.argv), "once") },
			jobs: {
				ready: () => true,
				place: () => ((n += 1), { id: `d${n}`, dir: doorJobDir(jp, n), markerRoot: path.dirname(jp.markers), log: jobLogOf(jp, `d${n}`) }),
				started: (_req, j) => (startedJobs.push({ id: j.id, marker: j.marker, control: j.control }), true),
				failed: () => {},
			},
		});
		const scan = jobRunOf(built.path);
		try {
			if (!forker) throw new Error("forker did not build");
			if (!(await js.start())) throw new Error("the job relay did not start");
			const sb = path.join(top, "job.sb");
			fs.writeFileSync(sb, seatbeltProfile({ ...buildPolicy(env, { caches: false, processEnv: {} }), door: { socket: jp.socket, marker: jm, markerRoot: path.dirname(jp.markers), shims: jp.shims, waitMs: 5000 } }, `PG-${JRUN}`));
			const jrun = async (args: string[]) => {
				const p = Bun.spawn(["/usr/bin/sandbox-exec", "-f", sb, path.join(jp.shims, "guard-door"), "--job", ...args], { cwd: root, env: { PATH: "/usr/bin:/bin", PI_GUARD_DOOR: jp.socket, PI_GUARD_RUN: JRUN, PI_GUARD_DOOR_WAIT_MS: "5000" }, stdout: "pipe", stderr: "pipe" });
				const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
				return { out, err, code };
			};
			const once = await jrun([forker, "30"]);
			const j = startedJobs[0];
			let flagged: number[] = [];
			for (let i = 0; j && i < 60 && !flagged.length; i++) {
				flagged = (await scanJobs(scan, j.control, [j.marker])).get(j.marker)?.map((p) => p.pid) ?? [];
				if (!flagged.length) await Bun.sleep(50);
			}
			const session = jobMarkerOf(jp);
			fs.mkdirSync(path.dirname(session), { recursive: true });
			fs.writeFileSync(session, "", { mode: 0o400 });
			const bySession = (await scanJobs(scan, jp.control, [session])).get(session) ?? [];
			if (want("door-job-once")) results.push(["door-job-once", once.code === 0 && once.out.includes("door job d1 started") && jobCards.length === 1 && flagged.length > 0 && !bySession.length, `exit ${once.code}, cards ${jobCards.length}, flagged by its own scan ${JSON.stringify(flagged)}, by the session scan ${bySession.length}`]);
			const cardsBefore = jobCards.length;
			// /usr/bin/quota (setuid root): passes every plain-door check, so the setuid check is what refuses it (/bin/ps is the
			// process-list helper, refused before its program is read since Gemini review #7).
			const suid = await jrun(["/usr/bin/quota"]);
			if (want("door-job-setuid-refused")) results.push(["door-job-setuid-refused", suid.code === 126 && suid.err.includes("setuid or setgid") && jobCards.length === cardsBefore, `exit ${suid.code}: ${suid.err.trim()}; cards ${jobCards.length - cardsBefore}`]);
			const left = j ? await stopJobs(scan, j.control, [j.marker], 500) : [{ pid: -1 }];
			const after = j ? ((await scanJobs(scan, j.control, [j.marker])).get(j.marker) ?? []) : [];
			const alive = flagged.filter((pid) => {
				try {
					process.kill(pid, 0);
					return true;
				} catch {
					return false;
				}
			});
			if (want("door-job-ends-with-session")) results.push(["door-job-ends-with-session", !!j && !left.length && !after.length && !alive.length, `left ${left.length}, after ${after.length}, alive ${JSON.stringify(alive)}`]);
		} catch (e) {
			for (const name of ["door-job-once", "door-job-setuid-refused", "door-job-ends-with-session"]) if (want(name) && !results.some(([x]) => x === name)) results.push([name, false, String(e)]);
		} finally {
			js.stop();
		}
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
