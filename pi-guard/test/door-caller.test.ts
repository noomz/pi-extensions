/**
 * T23 P2.1 Task 4 (D1, roadmap unproven item 6): the real relay's caller check against the real Seatbelt profile. The
 * relay refuses an unboxed caller, a caller boxed with another session's profile, and a boxed caller naming another
 * run; each refusal reaches pi-guard as nothing. It accepts the right run, and exits within 1 s when its stdin closes.
 */
import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";
import { buildPolicy } from "../src/box/policy.ts";
import { seatbeltProfile } from "../src/box/seatbelt.ts";
import { buildDoor, execRunner, findCompiler } from "../src/door/build.ts";
import { doorPlaces, markerOf } from "../src/door/places.ts";
import { DoorServer } from "../src/door/server.ts";
import type { DoorCtx } from "../src/door/verdict.ts";

const compiler = process.platform === "darwin" ? await findCompiler(execRunner) : undefined;
if (!compiler) console.log(`note: door caller tests skipped (${process.platform !== "darwin" ? "not macOS" : "no C compiler"})`);

describe.if(!!compiler)("the relay's caller check (real build, real sandbox-exec)", () => {
	// Short: the socket path must fit sun_path. No scratch dirs in the policy, so nothing under it is box-writable.
	const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgdc-"));
	afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
	const home = path.join(top, "h");
	const root = path.join(home, "proj");
	fs.mkdirSync(root, { recursive: true });
	const env = { root, home, cdpath: false, scratch: [] as string[] };
	const places = doorPlaces(env, "this-session");
	const other = doorPlaces(env, "other-session");
	const RUN = "toolu_01-aaaa1111";
	const OTHER_RUN = "toolu_02-bbbb2222";

	let bin = "";
	let relay: ReturnType<typeof Bun.spawn> | undefined;
	const lines: string[] = [];
	const profileOf = (p: typeof places, run: string) => {
		const file = path.join(top, `${run}-${path.basename(p.markers)}.sb`);
		const policy = { ...buildPolicy(env, { caches: false, processEnv: {} }), door: { socket: places.socket, marker: markerOf(p, run), markerRoot: path.dirname(p.markers), shims: p.shims, waitMs: 3000 } };
		fs.writeFileSync(file, seatbeltProfile(policy, `PG-${run}`));
		return file;
	};
	const client = async (argv: string[], run: string) => {
		const p = Bun.spawn(argv, { cwd: root, env: { PATH: "/usr/bin:/bin", PI_GUARD_DOOR: places.socket, PI_GUARD_RUN: run, PI_GUARD_DOOR_WAIT_MS: "3000" }, stdout: "pipe", stderr: "pipe" });
		const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
		return { out, err, code };
	};

	test("setup: the relay listens", async () => {
		const built = await buildDoor(places);
		expect(built.ok).toBe(true);
		if (!built.ok) return;
		bin = built.path;
		for (const m of [markerOf(places, RUN), markerOf(places, OTHER_RUN), markerOf(other, RUN)]) {
			fs.mkdirSync(path.dirname(m), { recursive: true });
			fs.writeFileSync(m, "");
		}
		fs.mkdirSync(path.dirname(places.socket), { recursive: true, mode: 0o700 });
		fs.writeFileSync(places.control, "");
		relay = Bun.spawn([bin, "--relay", places.socket, places.markers, places.control], { stdin: "pipe", stdout: "pipe", stderr: "pipe" });
		const reader = (relay.stdout as ReadableStream<Uint8Array>).getReader();
		void (async () => {
			let buf = "";
			for (;;) {
				const { value, done } = await reader.read();
				if (done) return;
				buf += new TextDecoder().decode(value);
				let i: number;
				while ((i = buf.indexOf("\n")) >= 0) {
					const line = buf.slice(0, i);
					buf = buf.slice(i + 1);
					lines.push(line);
					const m = JSON.parse(line) as { id?: number; argv?: string[] };
					// Answer every request pi-guard gets: exit 3 with the argv echoed.
					if (m.id && m.argv) (relay?.stdin as { write(s: string): void }).write(`${m.id} o ${Buffer.from(m.argv.map((a) => Buffer.from(a, "base64").toString()).join(" ")).toString("base64")}\n${m.id} x 3\n`);
				}
			}
		})();
		const until = Date.now() + 3000;
		while (!lines.includes('{"ready":true}') && Date.now() < until) await Bun.sleep(10);
		expect(lines).toContain('{"ready":true}');
	}, 30_000);
	test("an unboxed caller (this test process, nc -U): refused, nothing reaches pi-guard", async () => {
		const before = lines.length;
		const r = await client([bin, "ps", "aux"], RUN);
		expect(r.code).toBe(126);
		expect(r.err).toContain("only for calls pi-guard runs in its sandbox");
		const nc = Bun.spawnSync(["/usr/bin/nc", "-w", "1", "-U", places.socket], { stdin: Buffer.from(`${RUN} cHM=\n`) });
		expect(nc.stdout.toString()).toContain("x 126");
		expect(lines.length).toBe(before);
	});
	test("a caller boxed with another session's profile: refused", async () => {
		const before = lines.length;
		const r = await client(["/usr/bin/sandbox-exec", "-f", profileOf(other, RUN), bin, "ps"], RUN);
		expect(r.code).toBe(126);
		expect(lines.length).toBe(before);
	});
	test("a boxed caller naming another run's id: refused", async () => {
		const before = lines.length;
		const r = await client(["/usr/bin/sandbox-exec", "-f", profileOf(places, RUN), bin, "ps"], OTHER_RUN);
		expect(r.code).toBe(126);
		expect(lines.length).toBe(before);
	});
	test("the right run: accepted, with its expanded argv and its real cwd", async () => {
		const r = await client(["/usr/bin/sandbox-exec", "-f", profileOf(places, RUN), bin, "ps", "-p", "1"], RUN);
		expect([r.code, r.out]).toEqual([3, "ps -p 1"]);
		const req = JSON.parse(lines.at(-1) as string) as { run: string; cwd: string };
		expect(req.run).toBe(RUN);
		expect(Buffer.from(req.cwd, "base64").toString()).toBe(root);
	});
	test("a link named after the program is the client too", async () => {
		const link = path.join(top, "ps");
		fs.symlinkSync(bin, link);
		const r = await client(["/usr/bin/sandbox-exec", "-f", profileOf(places, RUN), link, "aux"], RUN);
		expect([r.code, r.out]).toEqual([3, "ps aux"]);
	});
	test("the relay exits within 1 s of its stdin closing, and the socket is gone", async () => {
		(relay?.stdin as { end(): void }).end();
		const t = performance.now();
		await relay?.exited;
		expect(performance.now() - t).toBeLessThan(1000);
		expect(fs.existsSync(places.socket)).toBe(false);
	});
});

describe.if(!!compiler)("the control file and big outputs (real build, real sandbox-exec)", () => {
	const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgdc-"));
	afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
	const home = path.join(top, "h");
	const root = path.join(home, "proj");
	fs.mkdirSync(root, { recursive: true });
	const env = { root, home, cdpath: false, scratch: [] as string[] };
	const places = doorPlaces(env, "big-session");
	const RUN = "toolu_03-cccc3333";
	const BIG = Array.from({ length: 40_000 }, (_, i) => `${String(10_000 + i).padStart(5)}     1 ${String(10_000 + i).padStart(5)} me       S       01:02:03 /usr/bin/some-program --with a long argument list ${"x".repeat(60)} ${i}`).join("\n");
	let server: DoorServer | undefined;
	let helper = async (): Promise<{ stdout: string; stderr: string; code: number }> => ({ stdout: BIG, stderr: "", code: 0 });
	const profile = (extra = "") => {
		const file = path.join(top, `p${extra ? "-wide" : ""}.sb`);
		const policy = { ...buildPolicy(env, { caches: false, processEnv: {} }), door: { socket: places.socket, marker: markerOf(places, RUN), markerRoot: path.dirname(places.markers), shims: places.shims, waitMs: 10_000 } };
		fs.writeFileSync(file, seatbeltProfile(policy, `PG-${RUN}`) + extra);
		return file;
	};
	const boxed = async (sb: string, argv: string[], waitMs = 10_000) => {
		const p = Bun.spawn(["/usr/bin/sandbox-exec", "-f", sb, ...argv], { cwd: root, env: { PATH: "/usr/bin:/bin", PI_GUARD_DOOR: places.socket, PI_GUARD_RUN: RUN, PI_GUARD_DOOR_WAIT_MS: String(waitMs) }, stdout: "pipe", stderr: "pipe" });
		const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
		return { out, err, code };
	};
	const records: string[] = [];
	test("setup: DoorServer on the real relay, the helper answering 40000 rows", async () => {
		const built = await buildDoor(places);
		expect(built.ok).toBe(true);
		if (!built.ok) return;
		const m = markerOf(places, RUN);
		fs.mkdirSync(path.dirname(m), { recursive: true });
		fs.writeFileSync(m, "");
		const ctx = (): DoorCtx => ({ env, boundary: { folders: [] }, rules: [], marked: false, answers: new Map(), refused: new Set(), inflight: new Set([RUN]), resolve: () => "/bin/ps", exists: () => false });
		server = new DoorServer({ binary: built.path, places, hooks: { ctx, ask: async () => "once", record: (r) => void records.push(r.run) }, helper: () => helper() });
		expect(await server.start()).toBe(true);
		expect(BIG.length).toBeGreaterThan(5 << 20);
	}, 30_000);
	test("a helper output over 5 MiB reaches the boxed client whole, in many frames", async () => {
		const r = await boxed(profile(), [path.join(places.shims, "ps"), "aux"]);
		expect(r.code).toBe(0);
		// The aux table: a header and one line per row.
		expect(r.out.trimEnd().split("\n").length).toBe(40_001);
		expect(r.out).toContain("--with a long argument list");
	}, 60_000);
	test("review F8c: after Once, a program silent for longer than the client's wait ends with its own exit code, not 75", async () => {
		helper = async () => {
			await Bun.sleep(1000);
			return { stdout: "  101     1   101 me       S       01:02:03 /usr/bin/quiet\n", stderr: "", code: 0 };
		};
		try {
			const r = await boxed(profile(), [path.join(places.shims, "ps"), "-p", "101", "-o", "pid="], 200);
			expect([r.code, r.out.trim(), r.err]).toEqual([0, "101", ""]);
		} finally {
			helper = async () => ({ stdout: BIG, stderr: "", code: 0 });
		}
	}, 30_000);
	test("a boxed caller whose sandbox may also write the control file: refused (prototype 1: the control test is needed)", async () => {
		const before = records.length;
		const wide = profile(`(allow file-write* (literal ${JSON.stringify(places.control)}))\n`);
		const r = await boxed(wide, [path.join(places.shims, "ps")]);
		expect(r.code).toBe(126);
		expect(r.err).toContain("only for calls pi-guard runs in its sandbox");
		expect(records.length).toBe(before);
		// The same caller without that allow is let in.
		const ok = await boxed(profile(), [path.join(places.shims, "ps"), "-p", "10000", "-o", "pid="]);
		expect([ok.code, ok.out.trim()]).toEqual([0, "10000"]);
		server?.stop();
	}, 30_000);
});
