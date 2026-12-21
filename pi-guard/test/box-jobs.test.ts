/**
 * T24 P3.1 (SPEC-boundary I.job): the job scan, stop, alive and start modes of guard-door (Task 1). Real build, real
 * sandbox-exec; skipped with a note off macOS or with no C compiler. Every process a test starts is stopped by pid in
 * afterEach.
 */
import { afterAll, afterEach, describe, expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";
import { buildPolicy } from "../src/box/policy.ts";
import { seatbeltProfile } from "../src/box/seatbelt.ts";
import { buildDoor, execRunner, findCompiler } from "../src/door/build.ts";
import { doorPlaces, markerOf } from "../src/door/places.ts";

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

