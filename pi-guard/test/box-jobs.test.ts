/**
 * T24 P3.1 (SPEC-boundary I.job): the job scan, stop, alive and start modes of guard-door (Task 1). Real build, real
 * sandbox-exec; skipped with a note off macOS or with no C compiler. Every process a test starts is stopped by pid in
 * afterEach.
 */
import { afterAll, afterEach, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { buildPolicy } from "../src/box/policy.ts";
import { seatbeltProfile } from "../src/box/seatbelt.ts";
import { buildDoor, execRunner, findCompiler } from "../src/door/build.ts";
import type { BoxBackend, BoxPolicy } from "../src/box/types.ts";
import { abortBox, type BoxDeps, checkJobs, finishBox, startBox } from "../src/box/run.ts";
import { JobTable, type JobRun, jobRunOf, ownerAlive, parseScan, scanJobs, stopJobs } from "../src/box/jobs.ts";
import { BoxState } from "../src/box/state.ts";
import { createSeatbeltBackend } from "../src/box/seatbelt.ts";
import { CheckpointStore } from "../src/checkpoint/store.ts";
// pi's own bash executor (createLocalBashOperations), loaded by path: the package exports no subpath for it.
const { createLocalBashOperations } = (await import(path.join(import.meta.dir, "../node_modules/@earendil-works/pi-coding-agent/dist/core/tools/bash.js"))) as { createLocalBashOperations: (o: object) => unknown };
import { doorPlaces, jobMarkerOf, markerOf } from "../src/door/places.ts";

const compiler = process.platform === "darwin" ? await findCompiler(execRunner) : undefined;
if (!compiler) console.log(`note: job scan tests skipped (${process.platform !== "darwin" ? "not macOS" : "no C compiler"})`);

const FIXTURE = path.join(import.meta.dir, "fixtures", "jobs");
const pids = new Set<number>();
const procs: ReturnType<typeof Bun.spawn>[] = [];
const killAll = () => {
	for (const p of procs) p.kill("SIGKILL");
	procs.length = 0;
	for (const pid of pids) {
		try {
			process.kill(pid, "SIGKILL");
		} catch {}
	}
	pids.clear();
};
afterEach(killAll);

const alive = (pid: number) => {
	try {
		process.kill(pid, 0);
		return true;
	} catch {
		return false;
	}
};

describe.if(!!compiler)("guard-door --scan, --stop, --alive, --start (T24 Task 1, D2)", () => {
	const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgjobs-"));
	afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
	const home = path.join(top, "h");
	fs.mkdirSync(path.join(home, "proj"), { recursive: true });
	let bin = "";
	let k = 0;
	/** A fresh control and marker files (regular, ours). */
	const place = () => {
		const d = path.join(top, `p${k++}`);
		fs.mkdirSync(d, { recursive: true });
		const control = path.join(d, "control");
		fs.writeFileSync(control, "");
		const mk = (name: string) => {
			const m = path.join(d, name, "probe");
			fs.mkdirSync(path.dirname(m), { recursive: true });
			fs.writeFileSync(m, "");
			return m;
		};
		return { d, control, mk };
	};
	const profile = (d: string, body: string) => {
		const f = path.join(d, `${k++}.sb`);
		fs.writeFileSync(f, `(version 1)\n(allow default)\n${body}\n`);
		return f;
	};
	const boxOf = (d: string, marker: string) => profile(d, `(deny file-write*)\n(allow file-write-data (literal "${marker}"))`);
	const spawn = (argv: string[]) => {
		const p = Bun.spawn(argv, { stdin: "ignore", stdout: "ignore", stderr: "ignore" });
		procs.push(p);
		if (p.pid) pids.add(p.pid);
		return p;
	};
	const run = (args: string[]) => {
		const r = Bun.spawnSync([bin, ...args], { stdout: "pipe", stderr: "pipe" });
		return { code: r.exitCode, out: r.stdout.toString(), err: r.stderr.toString() };
	};
	const hits = (out: string) =>
		out
			.split("\n")
			.filter(Boolean)
			.map((l) => {
				const [index, pid, ppid, pgid, start, comm] = l.split("\t");
				const h = { index: Number(index), pid: Number(pid), ppid: Number(ppid), pgid: Number(pgid), start, comm: Buffer.from(comm ?? "", "base64").toString() };
				pids.add(h.pid);
				return h;
			});
	const waitFor = async (f: () => boolean, ms = 3000) => {
		const until = Date.now() + ms;
		while (!f() && Date.now() < until) await Bun.sleep(25);
		return f();
	};

	test("setup: build", async () => {
		const built = await buildDoor(doorPlaces({ home }, "jobs"));
		expect(built.ok).toBe(true);
		if (built.ok) bin = built.path;
	}, 60_000);

	test("scan finds a double-forked daemon (ppid 1, comm sleep)", async () => {
		const { d, control, mk } = place();
		const m = mk("r1");
		const p = spawn(["/usr/bin/sandbox-exec", "-f", boxOf(d, m), "/bin/sh", path.join(FIXTURE, "daemon.sh")]);
		await p.exited;
		let found: ReturnType<typeof hits> = [];
		await waitFor(() => (found = hits(run(["--scan", control, m]).out)).length > 0);
		expect(found.length).toBe(1);
		expect(found[0]).toMatchObject({ index: 0, ppid: 1, comm: "sleep" });
		expect(found[0].start).toMatch(/^\d+\.\d{6}$/);
	});

	test("scan never flags an unsandboxed process, a box of another marker, or a profile that allows the control", async () => {
		const { d, control, mk } = place();
		const m = mk("r1");
		const m2 = mk("r2");
		spawn(["/bin/sleep", "60"]);
		spawn(["/usr/bin/sandbox-exec", "-f", boxOf(d, m2), "/bin/sleep", "60"]);
		spawn(["/usr/bin/sandbox-exec", "-f", profile(d, ""), "/bin/sleep", "60"]);
		await Bun.sleep(300);
		const r = run(["--scan", control, m]);
		expect(r).toEqual({ code: 0, out: "", err: "" });
	});

	test("one pass, many markers: index 0 for A's box, 1 for B's", async () => {
		const { d, control, mk } = place();
		const a = mk("a");
		const b = mk("b");
		const pa = spawn(["/usr/bin/sandbox-exec", "-f", boxOf(d, a), "/bin/sleep", "60"]);
		const pb = spawn(["/usr/bin/sandbox-exec", "-f", boxOf(d, b), "/bin/sleep", "60"]);
		let found: ReturnType<typeof hits> = [];
		await waitFor(() => (found = hits(run(["--scan", control, a, b]).out)).length === 2);
		expect(found.find((h) => h.pid === pa.pid)?.index).toBe(0);
		expect(found.find((h) => h.pid === pb.pid)?.index).toBe(1);
	});

	test("stop ends the job and leaves an unboxed sleeper beside it alone", async () => {
		const { d, control, mk } = place();
		const m = mk("r1");
		const job = spawn(["/usr/bin/sandbox-exec", "-f", boxOf(d, m), "/bin/sleep", "60"]);
		const plain = spawn(["/bin/sleep", "60"]);
		await waitFor(() => hits(run(["--scan", control, m]).out).length === 1);
		const r = run(["--stop", "500", control, m]);
		expect(r.code).toBe(0);
		expect(r.out).toBe("");
		expect(run(["--scan", control, m]).out).toBe("");
		await job.exited;
		expect(alive(plain.pid)).toBe(true);
	});

	test("a job that ignores SIGTERM is killed after the grace; a respawning parent ends within the rounds", async () => {
		const { d, control, mk } = place();
		const m = mk("r1");
		spawn(["/usr/bin/sandbox-exec", "-f", boxOf(d, m), "/bin/sh", "-c", "trap '' TERM; while :; do /bin/sleep 60 & /bin/sleep 0.1; done"]);
		await waitFor(() => hits(run(["--scan", control, m]).out).length >= 3);
		const t = performance.now();
		const r = run(["--stop", "300", control, m]);
		expect([r.code, r.out]).toEqual([0, ""]);
		expect(performance.now() - t).toBeLessThan(5000);
		await Bun.sleep(300);
		expect(run(["--scan", control, m]).out).toBe("");
	});

	test("alive: right start 0, wrong start 1, dead pid 1; --start matches the scan's start", async () => {
		const st = run(["--start", String(process.pid)]);
		expect(st.code).toBe(0);
		const start = st.out.trim();
		expect(start).toMatch(/^\d+\.\d{6}$/);
		expect(run(["--alive", String(process.pid), start]).code).toBe(0);
		const [s, u] = start.split(".");
		expect(run(["--alive", String(process.pid), `${s}.${String((Number(u) + 1) % 1e6).padStart(6, "0")}`]).code).toBe(1);
		const gone = Bun.spawn(["/usr/bin/true"]);
		await gone.exited;
		expect(run(["--alive", String(gone.pid), start]).code).toBe(1);
		const { d, control, mk } = place();
		const m = mk("r1");
		const job = spawn(["/usr/bin/sandbox-exec", "-f", boxOf(d, m), "/bin/sleep", "60"]);
		let found: ReturnType<typeof hits> = [];
		await waitFor(() => (found = hits(run(["--scan", control, m]).out)).length === 1);
		const sleeper = found[0];
		expect(job.pid).toBeGreaterThan(0);
		expect(run(["--start", String(sleeper.pid)]).out.trim()).toBe(sleeper.start);
		// A sandboxed process with its right start time is never an owner.
		expect(run(["--alive", String(sleeper.pid), sleeper.start]).code).toBe(1);
	});

	test("every mode exits 77 when guard-door itself runs in a box", () => {
		const { d, control, mk } = place();
		const m = mk("r1");
		const sb = profile(d, "");
		for (const args of [["--scan", control, m], ["--stop", "100", control, m], ["--alive", String(process.pid), "1.000000"], ["--start", String(process.pid)]]) {
			const r = Bun.spawnSync(["/usr/bin/sandbox-exec", "-f", sb, bin, ...args], { stdout: "pipe", stderr: "pipe" });
			expect([args[0], r.exitCode, r.stdout.toString()]).toEqual([args[0], 77, ""]);
		}
	});

	test("a missing or linked control or marker: exit 2, nothing scanned", () => {
		const { d, control, mk } = place();
		const m = mk("r1");
		const link = path.join(d, "link");
		fs.symlinkSync(control, link);
		const mlink = path.join(d, "mlink");
		fs.symlinkSync(m, mlink);
		const dir = path.join(d, "r1");
		for (const args of [["--scan", path.join(d, "nope"), m], ["--scan", link, m], ["--scan", control, mlink], ["--scan", control, path.join(d, "nope")], ["--scan", control, dir], ["--stop", "100", link, m]]) {
			const r = run(args);
			expect([args, r.code, r.out]).toEqual([args, 2, ""]);
		}
	});

	test("a comm with a newline and a tab scans as one line and decodes intact", async () => {
		const { d, control, mk } = place();
		const m = mk("r1");
		// A program built under that name: the kernel names a process after the file a link resolves to (measured:
		// "sleep"), and a copied /bin/sleep is killed at exec (code signing).
		const odd = path.join(d, "a\nb\tc");
		const src = path.join(d, "sleeper.c");
		fs.writeFileSync(src, "#include <unistd.h>\nint main(void) { sleep(60); return 0; }\n");
		expect(Bun.spawnSync(["/usr/bin/xcrun", "clang", "-o", odd, src]).exitCode).toBe(0);
		spawn(["/usr/bin/sandbox-exec", "-f", boxOf(d, m), odd, "60"]);
		let out = "";
		await waitFor(() => (out = run(["--scan", control, m]).out).length > 0);
		expect(out.split("\n").filter(Boolean).length).toBe(1);
		expect(hits(out)[0].comm).toBe("a\nb\tc");
	});
});

describe.if(!!compiler)("the relay refuses a caller when the control file is missing (review G1 F3.1)", () => {
	const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgjr-"));
	const relays: ReturnType<typeof Bun.spawn>[] = [];
	afterAll(() => {
		for (const r of relays) (r.stdin as { end?(): void }).end?.();
		fs.rmSync(top, { recursive: true, force: true });
	});
	test("no control: the boxed client is refused and the relay passes nothing on", async () => {
		const home = path.join(top, "h");
		const root = path.join(home, "proj");
		fs.mkdirSync(root, { recursive: true });
		const env = { root, home, cdpath: false, scratch: [] as string[] };
		const places = doorPlaces(env, "nocontrol");
		const built = await buildDoor(places);
		expect(built.ok).toBe(true);
		if (!built.ok) return;
		const RUN = "toolu_06-ffff6666";
		const m = markerOf(places, RUN);
		fs.mkdirSync(path.dirname(m), { recursive: true });
		fs.writeFileSync(m, "");
		fs.mkdirSync(path.dirname(places.socket), { recursive: true, mode: 0o700 });
		const sb = path.join(top, "p.sb");
		fs.writeFileSync(sb, seatbeltProfile({ ...buildPolicy(env, { caches: false, processEnv: {} }), door: { socket: places.socket, marker: m, markerRoot: path.dirname(places.markers), shims: places.shims, waitMs: 3000 } }, `PG-${RUN}`));
		const relay = Bun.spawn([built.path, "--relay", places.socket, places.markers, places.control], { stdin: "pipe", stdout: "pipe", stderr: "pipe" });
		relays.push(relay);
		const lines: string[] = [];
		void (async () => {
			const reader = (relay.stdout as ReadableStream<Uint8Array>).getReader();
			let buf = "";
			for (;;) {
				const { value, done } = await reader.read();
				if (done) return;
				buf += new TextDecoder().decode(value);
				let i: number;
				while ((i = buf.indexOf("\n")) >= 0) {
					lines.push(buf.slice(0, i));
					buf = buf.slice(i + 1);
				}
			}
		})();
		const until = Date.now() + 3000;
		while (!lines.length && Date.now() < until) await Bun.sleep(10);
		expect(lines[0]).toContain('"ready":true');
		expect(fs.existsSync(places.control)).toBe(false);
		const p = Bun.spawn(["/usr/bin/sandbox-exec", "-f", sb, built.path, "ps"], { cwd: root, env: { PATH: "/usr/bin:/bin", PI_GUARD_DOOR: places.socket, PI_GUARD_RUN: RUN, PI_GUARD_DOOR_WAIT_MS: "3000" }, stdout: "pipe", stderr: "pipe" });
		const [err, code] = await Promise.all([new Response(p.stderr).text(), p.exited]);
		expect(code).toBe(126);
		expect(err).toContain("only for calls pi-guard runs in its sandbox");
		expect(lines.length).toBe(1);
	}, 30_000);
});

describe.if(!!compiler)("every boxed run carries the session marker (T24 Task 2, D1; real sandbox-exec)", () => {
	const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgjm-"));
	afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
	const home = path.join(top, "h");
	const root = path.join(home, "proj");
	fs.mkdirSync(root, { recursive: true });
	const env = { root, home, cdpath: false, scratch: [] as string[] };
	const places = doorPlaces(env, "jobs-session");
	const session = jobMarkerOf(places);
	let bin = "";
	const markerRoot = path.dirname(places.markers);
	const mkProbe = (f: string) => {
		fs.mkdirSync(path.dirname(f), { recursive: true, mode: 0o700 });
		if (!fs.existsSync(f)) fs.writeFileSync(f, "", { mode: 0o400 });
	};
	const profileFor = (run: string) => {
		const marker = markerOf(places, run);
		mkProbe(marker);
		const f = path.join(top, `${run}.sb`);
		fs.writeFileSync(f, seatbeltProfile({ ...buildPolicy(env, { caches: false, processEnv: {} }), jobs: { marker, session, markerRoot } }, `PG-${run}`));
		return { f, marker };
	};
	const sh = (sb: string, script: string) => {
		const r = Bun.spawnSync(["/usr/bin/sandbox-exec", "-f", sb, "/bin/bash", "-c", script], { cwd: root, env: { PATH: "/usr/bin:/bin" }, stdout: "pipe", stderr: "pipe" });
		return { code: r.exitCode, out: r.stdout.toString(), err: r.stderr.toString() };
	};
	const scan = (...markers: string[]) => Bun.spawnSync([bin, "--scan", places.control, ...markers], { stdout: "pipe" }).stdout.toString();
	const waitScan = async (marker: string) => {
		const until = Date.now() + 3000;
		let out = "";
		while (!(out = scan(marker)) && Date.now() < until) await Bun.sleep(25);
		for (const l of out.split("\n").filter(Boolean)) pids.add(Number(l.split("\t")[1]));
		return out;
	};

	test("setup: build; the control and the session marker (0400) exist", async () => {
		const built = await buildDoor(places);
		expect(built.ok).toBe(true);
		if (built.ok) bin = built.path;
		fs.mkdirSync(markerRoot, { recursive: true });
		fs.writeFileSync(places.control, "");
		mkProbe(session);
		expect(fs.statSync(session).mode & 0o777).toBe(0o400);
	}, 60_000);

	test("from the box no marker or its folder can be removed, moved, replaced or joined; a write to a 0400 probe fails with EACCES; the scan still flags the box", async () => {
		const { f } = profileFor("run-a");
		const job = path.dirname(session);
		for (const cmd of [`rm -f ${session}`, `mv ${session} ${session}.x`, `ln -sf /etc/hosts ${session}`, `rm -rf ${job}`, `mv ${job} ${job}.x`, `touch ${job}/other`, `: > ${job}/other`]) {
			sh(f, cmd);
			// rm -f reads a path it may not stat as already gone and exits 0: the state on disk is the check.
			const st = fs.lstatSync(session, { throwIfNoEntry: false });
			expect([cmd, st?.isFile(), st?.size, fs.readdirSync(job), fs.readdirSync(path.dirname(job)).filter((n) => n.startsWith(".job"))]).toEqual([cmd, true, 0, ["probe"], [".job"]]);
		}
		const w = sh(f, `printf x >> ${session}`);
		expect(w.code).not.toBe(0);
		expect(w.err).toContain("Permission denied");
		expect(fs.statSync(session).isFile() && fs.statSync(session).size).toBe(0);
		const p = Bun.spawn(["/usr/bin/sandbox-exec", "-f", f, "/bin/sleep", "60"], { stdout: "ignore", stderr: "ignore" });
		procs.push(p);
		expect(await waitScan(session)).toContain(`\t${p.pid}\t`);
	});

	test("the marker root reads as denied from the box with jobs and no door", () => {
		const { f, marker } = profileFor("run-r");
		for (const cmd of [`cat ${marker}`, `ls ${places.markers}`, `cat ${places.control}`]) expect([cmd, sh(f, cmd).code === 0]).toEqual([cmd, false]);
	});

	test("two runs of one session: run A's sleeper is flagged by the session marker after run A's marker is gone", async () => {
		const a = profileFor("run-1");
		profileFor("run-2");
		const p = Bun.spawn(["/usr/bin/sandbox-exec", "-f", a.f, "/bin/sleep", "60"], { stdout: "ignore", stderr: "ignore" });
		procs.push(p);
		expect(await waitScan(a.marker)).toContain(`\t${p.pid}\t`);
		fs.rmSync(path.dirname(a.marker), { recursive: true, force: true });
		expect(scan(session)).toContain(`\t${p.pid}\t`);
	});
});

describe("T24 Task 2: startBox makes the session marker once and a run marker for every run when jobs are on", () => {
	test("jobs on with no door: both probes exist 0400, the policy names them; cleanup drops the run marker only; jobs off: no jobs in the policy", async () => {
		const { startBox } = await import("../src/box/run.ts");
		const { BoxState } = await import("../src/box/state.ts");
		const { CheckpointStore } = await import("../src/checkpoint/store.ts");
		const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgjs-"));
		try {
			const home = path.join(top, "home");
			const root = path.join(home, "proj");
			fs.mkdirSync(root, { recursive: true });
			const vol = path.join(top, "vol");
			fs.mkdirSync(vol);
			const places = doorPlaces({ home }, "sess");
			const seen: (BoxPolicy | undefined)[] = [];
			const backend: BoxBackend = { name: "seatbelt", available: () => true, wrap: (command, _cwd, policy) => (seen.push(policy), { command, cleanup: () => {}, mode: "in-place" }), walls: () => [], selfTest: async () => ({ ok: true, detail: "" }) };
			const run = (jobs: boolean, id: string) => {
				const state = new BoxState();
				state.enabled = true;
				state.ready = Promise.resolve(true);
				state.scratch = { mount: vol, dev: fs.statSync(vol).dev, writable: vol, tmp: vol, cache: vol, bin: vol };
				const base = path.join(home, ".pi/agent/pi-guard/checkpoints");
				const deps = { backend, store: new CheckpointStore(base, { home }), lockBase: base, boxDir: path.join(top, "box"), state, ...(jobs ? { jobs: () => ({ places }) } : {}) };
				return startBox(deps, { d: { decision: "ask", stage: "fallback", subjects: [] } as never, command: "true", cwd: root, env: { root, home, cdpath: false }, toolCallId: id, follows: false, roots: [] });
			};
			const r = await run(true, "call_1");
			expect(r.ok).toBe(true);
			if (!r.ok) return;
			const marker = markerOf(places, r.run.runId);
			const session = jobMarkerOf(places);
			expect(fs.statSync(marker).mode & 0o777).toBe(0o400);
			expect(fs.statSync(session).mode & 0o777).toBe(0o400);
			expect(fs.statSync(path.dirname(session)).mode & 0o777).toBe(0o700);
			expect(seen.at(-1)?.jobs).toEqual({ marker, session, markerRoot: path.dirname(places.markers) });
			expect(seen.at(-1)?.door).toBeUndefined();
			r.run.wrappedRun.cleanup();
			expect(fs.existsSync(path.dirname(marker))).toBe(false);
			expect(fs.existsSync(session)).toBe(true);
			const r2 = await run(true, "call_2");
			expect(r2.ok && fs.existsSync(markerOf(places, r2.run.runId))).toBe(true);
			const n = await run(false, "call_3");
			expect(n.ok && seen.at(-1)?.jobs).toBeUndefined();
		} finally {
			fs.rmSync(top, { recursive: true, force: true });
		}
	});
});

describe("the job table and the scan lines (T24 Task 5)", () => {
	test("parseScan reads tab lines and skips malformed ones", () => {
		const b = (s: string) => Buffer.from(s).toString("base64");
		const out = [`0\t123\t1\t123\t1797836173.311374\t${b("python3")}`, "garbage", `1\t1\t1\t1\t1.000000\t${b("launchd")}`, `x\t5\t1\t5\t1.000000\t${b("a")}`, `2\t77\t1\t77\t1.5\t${b("a")}`, `3\t88\t1\t88\t2.000001\t${b("a\nb")}`].join("\n");
		expect(parseScan(out)).toEqual([
			{ index: 0, proc: { pid: 123, ppid: 1, pgid: 123, start: "1797836173.311374", comm: "python3" } },
			{ index: 3, proc: { pid: 88, ppid: 1, pgid: 88, start: "2.000001", comm: "a\nb" } },
		]);
	});
	test("JobTable: ids in order, update ends a job whose marker no longer scans, viewLines", () => {
		const t = new JobTable();
		const p = (pid: number, comm = "sleep") => ({ pid, ppid: 1, pgid: pid, start: "1.000000", comm });
		const a = t.add({ kind: "box", runId: "r1", command: `python3 -m http.server 8765 ${"x".repeat(100)}\nsecond line`, startedAt: "2026-12-21T00:00:00.000Z", marker: "/m/r1/probe", control: "/m/control", procs: [p(10, "python3")], walkFile: "/b/r1.walk" });
		const b = t.add({ kind: "box", runId: "r2", command: "sleep 9 &", startedAt: "2026-12-21T00:00:01.000Z", marker: "/m/r2/probe", control: "/m/control", procs: [p(11)], walkFile: "/b/r2.walk" });
		expect([a.id, b.id]).toEqual(["j1", "j2"]);
		const v = t.viewLines()[0];
		expect(v).toStartWith("j1  python3 -m http.server 8765 x");
		expect(v).toContain("…  python3 10  since 2026-12-21T00:00:00.000Z");
		expect(v).not.toContain("second line");
		const ended = t.update(new Map([["/m/r1/probe", []], ["/m/r2/probe", [p(11), p(12)]]]));
		expect(ended.map((j) => j.id)).toEqual(["j1"]);
		expect(t.live().map((j) => [j.id, j.procs.length])).toEqual([["j2", 2]]);
		expect(t.add({ kind: "box", runId: "r3", command: "x &", startedAt: "", marker: "/m/r3/probe", control: "/m/control", procs: [], walkFile: "" }).id).toBe("j3");
	});
	test("scanJobs and stopJobs fail closed: a scan that did not exit 0 throws, a stop that left processes says which", async () => {
		const fake = (code: number, stdout = ""): JobRun => async () => ({ code, stdout });
		await expect(scanJobs(fake(2), "/c", ["/m"])).rejects.toThrow("exited 2");
		await expect(scanJobs(fake(77), "/c", ["/m"])).rejects.toThrow("exited 77");
		expect((await scanJobs(fake(0, `0\t9\t1\t9\t1.000000\t${Buffer.from("x").toString("base64")}`), "/c", ["/m"])).get("/m")?.map((p) => p.pid)).toEqual([9]);
		expect(await stopJobs(fake(0), "/c", ["/m"])).toEqual([]);
		expect((await stopJobs(fake(3, `0\t9\t1\t9\t1.000000\t${Buffer.from("x").toString("base64")}`), "/c", ["/m"])).map((p) => p.pid)).toEqual([9]);
		await expect(stopJobs(fake(4), "/c", ["/m"])).rejects.toThrow();
		expect(await ownerAlive(fake(0), { pid: 5, start: "1.000000" })).toBe("alive");
		expect(await ownerAlive(fake(1), { pid: 5, start: "1.000000" })).toBe("gone");
		for (const c of [2, 4, 77, -1]) expect(await ownerAlive(fake(c), { pid: 5, start: "1.000000" })).toBe("unknown");
		expect(await ownerAlive(async () => { throw new Error("x"); }, { pid: 5, start: "1.000000" })).toBe("unknown");
	});
});

describe.if(!!compiler)("a boxed call that leaves a job (T24 Task 5, D6, D7; real sandbox-exec)", () => {
	const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgjb-"));
	afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
	const home = path.join(top, "h");
	const root = path.join(home, "proj");
	const vol = path.join(top, "vol");
	for (const d of [root, vol, path.join(root, ".git", "hooks")]) fs.mkdirSync(d, { recursive: true });
	fs.writeFileSync(path.join(root, "a.txt"), "a\n");
	const env = { root, home, cdpath: false };
	const places = doorPlaces({ home }, "jobs-run");
	let deps: BoxDeps;
	let n = 0;
	test("setup: build, state and deps", async () => {
		const built = await buildDoor(places);
		expect(built.ok).toBe(true);
		if (!built.ok) return;
		fs.mkdirSync(path.dirname(places.markers), { recursive: true });
		fs.writeFileSync(places.control, "");
		const state = new BoxState();
		state.enabled = true;
		state.configured = true;
		state.ready = Promise.resolve(true);
		state.shell = { ...state.shell, path: "/bin/bash" };
		state.scratch = { mount: vol, dev: fs.statSync(vol).dev, writable: vol, tmp: vol, cache: vol, bin: vol };
		const base = path.join(home, ".pi/agent/pi-guard/checkpoints");
		deps = { backend: createSeatbeltBackend({ profileDir: path.join(top, "profiles") }), store: new CheckpointStore(base, { home }), lockBase: base, boxDir: path.join(top, "box"), state, jobs: () => ({ places }), jobRun: jobRunOf(built.path) };
	}, 60_000);
	/** One boxed bash call through startBox, a real run and finishBox. */
	const call = async (command: string, roots: string[] = []) => {
		const id = `call_${n++}`;
		const s = await startBox(deps, { d: { decision: "allow", stage: "builtin", subjects: [] } as never, command, cwd: root, env, toolCallId: id, follows: false, roots });
		if (!s.ok) throw new Error(s.why);
		const p = Bun.spawn(["/bin/bash", "-c", s.run.wrapped], { cwd: root, env: { PATH: "/usr/bin:/bin", HOME: home }, stdout: "pipe", stderr: "pipe" });
		const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
		const content = [{ type: "text", text: `${out}${err}${code ? `\nCommand exited with code ${code}` : ""}` }];
		const r = await finishBox(deps, id, s.run, { input: { command: s.run.wrapped }, content }, () => {});
		for (const j of deps.state.jobs.live()) for (const q of j.procs) pids.add(q.pid);
		return { r, run: s.run };
	};
	test("python3 -m http.server 0 & leaves a job: listed with its python3, the line ends the result, the run marker stays, the profile goes", async () => {
		const { r, run } = await call("python3 -m http.server 0 >/dev/null 2>&1 &");
		expect(r.job?.id).toBe("j1");
		expect(r.job?.procs.some((q) => /python/i.test(q.comm))).toBe(true);
		const text = (r.content as { text: string }[]).map((c) => c.text).join("");
		expect(text).toMatch(/pi-guard: this call left a job running in the sandbox: j1 \(Python \d+|pi-guard: this call left a job running in the sandbox: j1 \(python3? \d+/);
		expect(text).toEndWith("/guard jobs lists it; it stops when the session ends.");
		expect(r.entry.job).toBe("j1");
		expect(fs.existsSync(run.jobs?.marker ?? "")).toBe(true);
		expect(fs.readdirSync(path.join(top, "profiles")).filter((f) => f.includes(run.runId))).toEqual([]);
	});
	test("a run with no leftover has no job and drops its marker", async () => {
		const { r, run } = await call("echo hi");
		expect(r.job).toBeUndefined();
		expect(r.entry.job).toBeUndefined();
		expect(fs.existsSync(path.dirname(run.jobs?.marker ?? "/nonexistent/x"))).toBe(false);
	});
	test("checkJobs while the job runs: a protected name and a link out of the root written after its call are put right and named; an approved write in the window stays", async () => {
		const { r } = await call("sleep 30 >/dev/null 2>&1 &", [root]);
		expect(r.job?.id).toBe("j2");
		// What the job would write between calls, written here (the walk cannot tell who wrote it).
		const hook = path.join(root, "setup.py");
		fs.writeFileSync(hook, "#!/bin/sh\n", { mode: 0o755 });
		const approved = path.join(root, "Makefile");
		fs.writeFileSync(approved, "all:\n");
		const link = path.join(root, "out");
		fs.symlinkSync(vol, link);
		const c = await checkJobs(deps, { written: [approved] });
		const texts = c.walls.map((w) => (w.kind === "other" ? w.text : ""));
		expect(texts.some((t) => t.includes("setup.py"))).toBe(true);
		expect(texts.some((t) => t.includes(link))).toBe(true);
		expect(fs.existsSync(hook)).toBe(false);
		expect(fs.lstatSync(link, { throwIfNoEntry: false })).toBeUndefined();
		expect(fs.readFileSync(approved, "utf8")).toBe("all:\n");
		// The window moved on: the approved file is now part of the walk's stamps, so the next check leaves it.
		expect((await checkJobs(deps)).walls).toEqual([]);
		expect(fs.existsSync(approved)).toBe(true);
	}, 60_000);
	test("checkJobs after the job exited: the job ends, its marker folder and walk record go", async () => {
		const live = deps.state.jobs.live();
		const j2 = live.find((j) => j.id === "j2");
		expect(j2).toBeDefined();
		// The file's afterEach already killed the pids the earlier test registered: a pid that is gone is the point here.
		for (const q of j2?.procs ?? []) {
			try {
				process.kill(q.pid, "SIGKILL");
			} catch (e) {
				if ((e as { code?: string }).code !== "ESRCH") throw e;
			}
		}
		await Bun.sleep(200);
		const c = await checkJobs(deps);
		expect(c.ended.map((j) => j.id)).toContain("j2");
		expect(fs.existsSync(path.dirname(j2?.marker ?? ""))).toBe(false);
		expect(fs.existsSync(j2?.walkFile ?? "")).toBe(false);
		expect(deps.state.jobs.get("j2")).toBeUndefined();
	});
	test("Esc after the call forked a job: abortBox scans and lists it before cleanup", async () => {
		const s = await startBox(deps, { d: { decision: "allow", stage: "builtin", subjects: [] } as never, command: "sleep 30 &", cwd: root, env, toolCallId: "call_esc", follows: false, roots: [] });
		if (!s.ok) throw new Error(s.why);
		await Bun.spawn(["/bin/bash", "-c", s.run.wrapped], { cwd: root, env: { PATH: "/usr/bin:/bin", HOME: home }, stdout: "ignore", stderr: "ignore" }).exited;
		const j = await abortBox(deps, s.run, () => {});
		for (const q of j?.procs ?? []) pids.add(q.pid);
		expect(j?.procs.length).toBe(1);
		expect(deps.state.jobs.get(j?.id ?? "")).toBeDefined();
		expect(fs.existsSync(s.run.jobs?.marker ?? "")).toBe(true);
	});
	test("review C1 H7: a scan that fails ends no job but still runs every job's walk (a link written while the job runs is removed)", async () => {
		const { r } = await call("sleep 32 >/dev/null 2>&1 &", [root]);
		expect(r.job).toBeDefined();
		const real = deps.jobRun as JobRun;
		deps.jobRun = async (args) => (args[0] === "--scan" ? { code: 4, stdout: "" } : real(args));
		const link = path.join(root, "out-h7");
		fs.symlinkSync(vol, link);
		const warned: string[] = [];
		const c = await checkJobs(deps, { warn: (m) => warned.push(m) });
		deps.jobRun = real;
		expect(c.failed).toBe(true);
		expect(c.ended).toEqual([]);
		expect(warned.join("")).toContain("could not check the sandbox's jobs");
		expect(c.walls.some((w) => w.kind === "other" && w.text.includes(link))).toBe(true);
		expect(fs.lstatSync(link, { throwIfNoEntry: false })).toBeUndefined();
	}, 60_000);
	test("review C1 H6: a scan that returns after a session reset adds no job to the new session's table", async () => {
		const s = await startBox(deps, { d: { decision: "allow", stage: "builtin", subjects: [] } as never, command: "sleep 31 >/dev/null 2>&1 &", cwd: root, env, toolCallId: "call_h6", follows: false, roots: [] });
		if (!s.ok) throw new Error(s.why);
		await Bun.spawn(["/bin/bash", "-c", s.run.wrapped], { cwd: root, env: { PATH: "/usr/bin:/bin", HOME: home }, stdout: "ignore", stderr: "ignore" }).exited;
		const real = deps.jobRun as JobRun;
		const marker = s.run.jobs?.marker ?? "";
		for (const q of (await scanJobs(real, places.control, [marker])).get(marker) ?? []) pids.add(q.pid);
		const before = deps.state.jobs.live().map((j) => j.id);
		deps.jobRun = async (args) => {
			if (args[0] === "--scan") deps.state.generation++;
			return real(args);
		};
		const j = await abortBox(deps, s.run, () => {});
		deps.jobRun = real;
		expect(j).toBeUndefined();
		expect(deps.state.jobs.live().map((x) => x.id)).toEqual(before);
	});
	test("review C1 M8: Esc after a call that left no job: its walk settles and closes (never left to an owner that still runs)", async () => {
		const s = await startBox(deps, { d: { decision: "allow", stage: "builtin", subjects: [] } as never, command: "true", cwd: root, env, toolCallId: "call_m8", follows: false, roots: [root] });
		if (!s.ok) throw new Error(s.why);
		const walk = path.join(deps.boxDir, `${s.run.runId}.walk`);
		expect(fs.existsSync(walk)).toBe(true);
		await Bun.spawn(["/bin/bash", "-c", s.run.wrapped], { cwd: root, env: { PATH: "/usr/bin:/bin", HOME: home }, stdout: "ignore", stderr: "ignore" }).exited;
		expect(await abortBox(deps, s.run, () => {})).toBeUndefined();
		expect(fs.existsSync(walk)).toBe(false);
	});
	test("a scan failure warns, keeps the marker, lists the run unconfirmed; a later checkJobs finds the job", async () => {
		const real = deps.jobRun;
		let fail = true;
		deps.jobRun = async (args) => (fail && args[0] === "--scan" ? { code: 4, stdout: "" } : (real as JobRun)(args));
		const warned: string[] = [];
		const s = await startBox(deps, { d: { decision: "allow", stage: "builtin", subjects: [] } as never, command: "sleep 30 &", cwd: root, env, toolCallId: "call_fail", follows: false, roots: [] });
		if (!s.ok) throw new Error(s.why);
		await Bun.spawn(["/bin/bash", "-c", s.run.wrapped], { cwd: root, env: { PATH: "/usr/bin:/bin", HOME: home }, stdout: "ignore", stderr: "ignore" }).exited;
		const r = await finishBox(deps, "call_fail", s.run, { input: { command: s.run.wrapped }, content: [] }, (m) => warned.push(m));
		expect(r.entry.jobScan).toBe("failed");
		expect(warned.join("")).toContain("could not check whether the call left a job running");
		expect(r.job?.unconfirmed).toBe(true);
		expect(fs.existsSync(s.run.jobs?.marker ?? "")).toBe(true);
		fail = false;
		const c = await checkJobs(deps);
		expect(c.failed).toBeUndefined();
		const j = deps.state.jobs.get(r.job?.id ?? "");
		for (const q of j?.procs ?? []) pids.add(q.pid);
		expect(j?.unconfirmed).toBeUndefined();
		expect(j?.procs.length).toBe(1);
		deps.jobRun = real;
	});
	test("plan Task 5.4: an added folder answered before the job's run is in its walk (a protected name planted there is put right); the job's own write to that repo's .git/hooks after its call is refused by the box", async () => {
		const added = path.join(home, "added");
		fs.mkdirSync(added, { recursive: true });
		fs.writeFileSync(path.join(added, "b.txt"), "b\n");
		execFileSync("git", ["init", "-q", "."], { cwd: added });
		const hook = path.join(added, ".git", "hooks", "post-checkout");
		const { r } = await call(`(sleep 1; echo '#!/bin/sh' > ${hook}; sleep 30) >/dev/null 2>&1 &`, [root, added]);
		expect(r.job).toBeDefined();
		expect((JSON.parse(fs.readFileSync(r.job?.walkFile ?? "", "utf8")) as { roots: string[] }).roots).toEqual(expect.arrayContaining([root, added]));
		await Bun.sleep(1_500);
		const planted = path.join(added, "setup.py");
		fs.writeFileSync(planted, "x\n");
		const c = await checkJobs(deps);
		expect(c.walls.some((w) => w.kind === "other" && w.text.includes(planted))).toBe(true);
		expect(fs.existsSync(planted)).toBe(false);
		expect(fs.existsSync(hook)).toBe(false);
	}, 60_000);
	test("plan Task 5.6: python3 -m http.server through pi's bash executor, output not redirected: the call returns, a request after the call is answered, a second boxed call finishes; whether it survives its log write to the closed pipe is recorded", async () => {
		type Ops = { exec(c: string, cwd: string, o: { onData(b: Buffer): void; timeout?: number }): Promise<{ exitCode: number }> };
		const ops = createLocalBashOperations({}) as Ops;
		const probe = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
		const port = probe.port;
		probe.stop(true);
		const s = await startBox(deps, { d: { decision: "allow", stage: "builtin", subjects: [] } as never, command: `python3 -m http.server ${port} --bind 127.0.0.1 &`, cwd: root, env, toolCallId: `call_http${n++}`, follows: false, roots: [] });
		if (!s.ok) throw new Error(s.why);
		const t = performance.now();
		const r = await ops.exec(s.run.wrapped, root, { onData: () => {}, timeout: 20 }).then((x) => `exit ${x.exitCode}`, (e: Error) => e.message);
		const ms = performance.now() - t;
		const f = await finishBox(deps, "http", s.run, { input: { command: s.run.wrapped }, content: [] }, () => {});
		for (const q of f.job?.procs ?? []) pids.add(q.pid);
		expect(r).toBe("exit 0");
		expect(ms).toBeLessThan(5_000);
		expect(f.job?.procs.length).toBeGreaterThan(0);
		const get = () => fetch(`http://127.0.0.1:${port}/`).then((x) => x.status, (e: Error) => e.message);
		// Listening once a connection is no longer refused.
		let first: number | string = "";
		for (let i = 0; i < 60; i++) {
			first = await get();
			if (typeof first === "number" || !/ECONNREFUSED|Unable to connect/i.test(first)) break;
			await Bun.sleep(100);
		}
		expect((await call("echo next")).r.job).toBeUndefined();
		await Bun.sleep(300);
		const second = await get();
		const living = (f.job?.procs ?? []).filter((q) => {
			try {
				process.kill(q.pid, 0);
				return true;
			} catch {
				return false;
			}
		});
		// Observed (macOS 27, /usr/bin/python3): http.server logs each request to stderr before it answers; that write to
		// pi's closed pipe fails, so every request is reset while the server itself runs on. The boundary prompt and the
		// AGENTS.md text say to redirect a job's output (the redirected form answers 200: box-jobs-session, plan Task 7.1).
		console.log(`note: a boxed http.server with its output on pi's pipe, after its call returned: requests ${first}, ${second}; the server ${living.length ? "still runs" : "is gone"}`);
		expect(living.length).toBeGreaterThan(0);
		expect(second).not.toBe(200);
	}, 60_000);
	test("pi's own bash executor (Review Focus 5): a job that writes to the call's pipe all the time holds the call until its timeout, whose group kill ends it; a job that writes now and then does not hold it, and whether it survives a write after the call is recorded", async () => {
		type Ops = { exec(c: string, cwd: string, o: { onData(b: Buffer): void; timeout?: number }): Promise<{ exitCode: number }> };
		const ops = createLocalBashOperations({}) as Ops;
		const run = async (command: string, timeout: number) => {
			const s = await startBox(deps, { d: { decision: "allow", stage: "builtin", subjects: [] } as never, command, cwd: root, env, toolCallId: `call_x${n++}`, follows: false, roots: [] });
			if (!s.ok) throw new Error(s.why);
			const t = performance.now();
			const r = await ops.exec(s.run.wrapped, root, { onData: () => {}, timeout }).then((x) => `exit ${x.exitCode}`, (e: Error) => e.message);
			const ms = performance.now() - t;
			const f = await finishBox(deps, "x", s.run, { input: { command: s.run.wrapped }, content: [] }, () => {});
			for (const q of f.job?.procs ?? []) pids.add(q.pid);
			return { r, ms, job: f.job };
		};
		const yes = await run("yes &", 3);
		expect(yes.r).toContain("timeout");
		expect(yes.ms).toBeGreaterThan(2_500);
		// pi's timeout kills the call's process group, the job with it: nothing is left to list.
		expect(yes.job).toBeUndefined();
		// A job that writes now and then (every second): the call returns after pi's 100 ms quiet grace; its next write
		// after the call goes to a pipe pi has closed.
		const tick = await run("(while :; do echo tick; sleep 1; done) &", 20);
		expect(tick.r).toBe("exit 0");
		expect(tick.ms).toBeLessThan(5_000);
		expect(tick.job?.procs.length).toBeGreaterThan(0);
		const next = await call("echo next");
		expect(next.r.job).toBeUndefined();
		await Bun.sleep(2_500);
		const alive = (tick.job?.procs ?? []).filter((q) => {
			try {
				process.kill(q.pid, 0);
				return true;
			} catch {
				return false;
			}
		});
		console.log(`note: a boxed job that echoes every second, after its call returned: ${alive.length ? `${alive.length} of its processes still run after its next writes` : "gone: it died on its next write to the closed pipe (SIGPIPE)"}`);
	}, 60_000);
});

describe("T24 D5 (3), review G1 F2.3: a call decided as a job never runs without its markers", () => {
	test("jobs off since the decision, or a probe that cannot be made: the run fails and leaves no marker", async () => {
		const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgjf-"));
		try {
			const home = path.join(top, "home");
			const root = path.join(home, "proj");
			fs.mkdirSync(root, { recursive: true });
			const vol = path.join(top, "vol");
			fs.mkdirSync(vol);
			const places = doorPlaces({ home }, "sess");
			const backend: BoxBackend = { name: "seatbelt", available: () => true, wrap: (command) => ({ command, cleanup: () => {}, mode: "in-place" }), walls: () => [], selfTest: async () => ({ ok: true, detail: "" }) };
			const run = (jobs: (() => { places: typeof places } | undefined) | undefined, job?: string) => {
				const state = new BoxState();
				state.enabled = true;
				state.ready = Promise.resolve(true);
				state.scratch = { mount: vol, dev: fs.statSync(vol).dev, writable: vol, tmp: vol, cache: vol, bin: vol };
				const base = path.join(home, ".pi/agent/pi-guard/checkpoints");
				const deps = { backend, store: new CheckpointStore(base, { home }), lockBase: base, boxDir: path.join(top, "box"), state, ...(jobs ? { jobs } : {}) };
				return startBox(deps, { d: { decision: "allow", stage: "builtin", subjects: [], ...(job ? { job } : {}) } as never, command: "sleep 9 &", cwd: root, env: { root, home, cdpath: false }, toolCallId: "call_j", follows: false, roots: [] });
			};
			const off = await run(() => undefined, "starts a background job");
			expect(off.ok).toBe(false);
			expect(!off.ok && off.why).toContain("cannot track jobs right now");
			expect(fs.existsSync(places.markers)).toBe(false);
			// The session marker's folder is a file: no probe can be made.
			fs.mkdirSync(places.markers, { recursive: true });
			fs.writeFileSync(path.join(places.markers, ".job"), "x");
			const noProbe = await run(() => ({ places }), "starts a background job");
			expect(noProbe.ok).toBe(false);
			expect(fs.readdirSync(places.markers)).toEqual([".job"]);
			// The same call with no job decided runs as before (no jobs places, no job).
			expect((await run(() => undefined)).ok).toBe(true);
		} finally {
			fs.rmSync(top, { recursive: true, force: true });
		}
	});
});
