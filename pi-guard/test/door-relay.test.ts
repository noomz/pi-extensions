/**
 * T23 P2.1 review F8 (Task 5b items 5, 6): the real relay under idle connects, a caller that stops reading, and a
 * caller's cwd that JSON would need to escape. Real build, real sandbox-exec; skipped with a note off macOS or with no
 * C compiler.
 */
import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { buildPolicy } from "../src/box/policy.ts";
import { seatbeltProfile } from "../src/box/seatbelt.ts";
import { buildDoor, DOOR_SOURCE, execRunner, findCompiler } from "../src/door/build.ts";
import { doorPlaces, markerOf } from "../src/door/places.ts";

const compiler = process.platform === "darwin" ? await findCompiler(execRunner) : undefined;
if (!compiler) console.log(`note: door relay tests skipped (${process.platform !== "darwin" ? "not macOS" : "no C compiler"})`);

const b64 = (s: string) => Buffer.from(s).toString("base64");
/** Raw bytes per answer frame, as DoorServer sends them. */
const FRAME = 48 << 10;

describe.if(!!compiler)("the relay under idle and stalled callers (real build, real sandbox-exec)", () => {
	const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgdr-"));
	const home = path.join(top, "h");
	const root = path.join(home, "proj");
	fs.mkdirSync(root, { recursive: true });
	const env = { root, home, cdpath: false, scratch: [] as string[] };
	const places = doorPlaces(env, "relay-session");
	const RUN = "toolu_04-dddd4444";
	let bin = "";
	let relay: ReturnType<typeof Bun.spawn> | undefined;
	const lines: string[] = [];
	const held: net.Socket[] = [];
	const stalled: ReturnType<typeof Bun.spawn>[] = [];
	afterAll(() => {
		for (const s of held) s.destroy();
		for (const p of stalled) p.kill("SIGKILL");
		(relay?.stdin as { end?(): void } | undefined)?.end?.();
		fs.rmSync(top, { recursive: true, force: true });
	});
	const sb = path.join(top, "p.sb");
	const boxedEnv = { PATH: "/usr/bin:/bin", PI_GUARD_DOOR: places.socket, PI_GUARD_RUN: RUN, PI_GUARD_DOOR_WAIT_MS: "10000" };
	/** One member call: the boxed client asks for ps; the answerer echoes the argv and exits 3. */
	const member = async (args: string[] = [], cwd = root) => {
		const t = performance.now();
		const p = Bun.spawn(["/usr/bin/sandbox-exec", "-f", sb, bin, "ps", ...args], { cwd, env: boxedEnv, stdout: "pipe", stderr: "pipe" });
		const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
		return { out, err, code, ms: performance.now() - t };
	};
	/** A boxed nc that sends a member request and never reads its answer: its stdout is a pipe nobody drains. */
	const stall = (what: string) => {
		const req = `${RUN} ${b64("ps")} ${b64(what)}`;
		const p = Bun.spawn(["/usr/bin/sandbox-exec", "-f", sb, "/bin/bash", "-c", `(printf '%s\\n' '${req}'; sleep 6) | /usr/bin/nc -U ${places.socket} | sleep 6`], { cwd: root, env: boxedEnv, stdout: "ignore", stderr: "ignore" });
		stalled.push(p);
		return p;
	};

	test("setup: the relay listens; the answerer sends big outputs for 'big' (12 MiB) and 'huge' (40 MiB)", async () => {
		const built = await buildDoor(places);
		expect(built.ok).toBe(true);
		if (!built.ok) return;
		bin = built.path;
		const m = markerOf(places, RUN);
		fs.mkdirSync(path.dirname(m), { recursive: true });
		fs.writeFileSync(m, "");
		fs.mkdirSync(path.dirname(places.socket), { recursive: true, mode: 0o700 });
		fs.writeFileSync(places.control, "");
		fs.writeFileSync(sb, seatbeltProfile({ ...buildPolicy(env, { caches: false, processEnv: {} }), door: { socket: places.socket, marker: m, markerRoot: path.dirname(places.markers), shims: places.shims, waitMs: 10_000 } }, `PG-${RUN}`));
		relay = Bun.spawn([bin, "--relay", places.socket, places.markers, places.control], { stdin: "pipe", stdout: "pipe", stderr: "pipe" });
		const sink = relay.stdin as { write(s: string): void; flush?(): void };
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
					if (!m.id || !m.argv) continue;
					const argv = m.argv.map((a) => Buffer.from(a, "base64").toString());
					const size = argv[1] === "huge" ? 40 << 20 : argv[1] === "big" ? 12 << 20 : 0;
					if (size) {
						const chunk = `${m.id} o ${Buffer.alloc(FRAME, 120).toString("base64")}\n`;
						for (let n = 0; n < size; n += FRAME) sink.write(chunk);
						sink.write(`${m.id} x 0\n`);
					} else sink.write(`${m.id} o ${b64(argv.join(" "))}\n${m.id} x 3\n`);
					sink.flush?.();
				}
			}
		})();
		const until = Date.now() + 3000;
		while (!lines.includes('{"ready":true}') && Date.now() < until) await Bun.sleep(10);
		expect(lines).toContain('{"ready":true}');
		const r = await member(["-p", "1"]);
		expect([r.code, r.out]).toEqual([3, "ps -p 1"]);
	}, 30_000);

	test("review 2, finding 8: 64 idle connects from 8 pids fill every slot; a member call still gets its frames within 3 s", async () => {
		// Each holder keeps MAX_UNASKED (8) connects open: one the relay closes as idle (IDLE_MS, reached first under load) is
		// opened again, so the 64 slots stay taken while the member call is made. It says "held" once it has held 8.
		const script = `const net = require("node:net"); let up = 0; const open = () => { const s = net.connect(process.argv[1]); s.on("connect", () => { if (++up === 8) console.log("held"); }); s.on("close", () => setTimeout(open, 10)); s.on("error", () => {}); }; for (let i = 0; i < 8; i++) open(); setTimeout(() => process.exit(0), 8000);`;
		const holders = Array.from({ length: 8 }, () => Bun.spawn([process.execPath, "-e", script, places.socket], { stdout: "pipe", stderr: "ignore" }));
		stalled.push(...holders);
		const outs = holders.map(() => "");
		await Promise.all(
			holders.map(async (h, i) => {
				const reader = (h.stdout as ReadableStream<Uint8Array>).getReader();
				while (!outs[i].includes("held")) {
					const { value, done } = await reader.read();
					if (done) break;
					outs[i] += new TextDecoder().decode(value);
				}
				reader.releaseLock();
			}),
		);
		expect(outs.every((o) => o.includes("held"))).toBe(true);
		const r = await member(["aux"]);
		expect([r.code, r.out]).toEqual([3, "ps aux"]);
		expect(r.ms).toBeLessThan(3000);
		for (const h of holders) h.kill("SIGKILL");
	}, 30_000);

	test("T24 P3.2 Task 11 (D10, review G1 F6.5): guard-door --job prog a b sends job:true with the program as given; a plain call and a link's --job word send none; a raw !run is refused", async () => {
		const dec = (a: string) => Buffer.from(a, "base64").toString();
		const sent = (from: number) => lines.slice(from).map((l) => JSON.parse(l) as { argv?: string[]; job?: boolean }).filter((m) => m.argv);
		let at = lines.length;
		const p = Bun.spawn(["/usr/bin/sandbox-exec", "-f", sb, bin, "--job", "/bin/echo", "a", "b"], { cwd: root, env: boxedEnv, stdout: "pipe", stderr: "pipe" });
		const [out, code] = await Promise.all([new Response(p.stdout).text(), p.exited]);
		expect([code, out]).toEqual([3, "/bin/echo a b"]);
		expect(sent(at).map((m) => [m.job, m.argv?.map(dec)])).toEqual([[true, ["/bin/echo", "a", "b"]]]);
		at = lines.length;
		const r = await member(["--job", "x"]);
		expect([r.code, r.out]).toEqual([3, "ps --job x"]);
		expect(sent(at).map((m) => [m.job, m.argv?.map(dec)])).toEqual([[undefined, ["ps", "--job", "x"]]]);
		// --job with no program, or an option where the program goes: usage, nothing sent.
		at = lines.length;
		for (const args of [["--job"], ["--job", "-x"]]) {
			const u = Bun.spawnSync(["/usr/bin/sandbox-exec", "-f", sb, bin, ...args], { cwd: root, env: boxedEnv, stdout: "pipe", stderr: "pipe" });
			expect(u.exitCode).toBe(2);
		}
		// A request whose run id carries the flag without its space is no run id.
		const raw = Bun.spawnSync(["/usr/bin/sandbox-exec", "-f", sb, "/bin/bash", "-c", `printf '%s\\n' '!job${RUN} ${b64("ps")}' | /usr/bin/nc -U ${places.socket}`], { cwd: root, env: boxedEnv, stdout: "pipe", stderr: "pipe" });
		expect(raw.stdout.toString()).toContain(`e ${b64("pi-guard: the door is only for calls pi-guard runs in its sandbox\n")}`);
		expect(sent(at)).toEqual([]);
	}, 30_000);

	test("an idle connect is closed within about 2 s, with no line to pi-guard", async () => {
		const before = lines.length;
		const s = net.connect(places.socket);
		const closed = new Promise<number>((resolve) => {
			const t = performance.now();
			s.on("close", () => resolve(performance.now() - t));
			s.on("error", () => undefined);
		});
		const ms = await Promise.race([closed, Bun.sleep(5000).then(() => -1)]);
		s.destroy();
		expect(ms).toBeGreaterThan(1500);
		expect(ms).toBeLessThan(3500);
		expect(lines.length).toBe(before);
	}, 30_000);

	test("a member client that stops reading delays another member call by under 100 ms", async () => {
		const base: number[] = [];
		for (let i = 0; i < 3; i++) base.push((await member()).ms);
		const before = lines.length;
		stall("big");
		// Its request reached pi-guard and the answer is queued at the relay.
		const until = Date.now() + 3000;
		while (lines.length === before && Date.now() < until) await Bun.sleep(10);
		await Bun.sleep(300);
		const during: number[] = [];
		for (let i = 0; i < 3; i++) {
			const r = await member();
			expect(r.code).toBe(3);
			during.push(r.ms);
		}
		const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[1];
		expect(median(during) - median(base)).toBeLessThan(100);
	}, 30_000);

	test("a caller whose answer overflows the relay's queue is closed and pi-guard is told it is gone", async () => {
		const before = lines.length;
		stall("huge");
		const until = Date.now() + 10_000;
		let id = 0;
		while (Date.now() < until) {
			const req = lines.slice(before).map((l) => JSON.parse(l) as { id?: number; argv?: string[]; gone?: boolean });
			id ||= req.find((m) => m.argv?.[1] === b64("huge"))?.id ?? 0;
			if (id && req.some((m) => m.id === id && m.gone)) break;
			await Bun.sleep(20);
		}
		expect(id).toBeGreaterThan(0);
		expect(lines.slice(before)).toContain(`{"id":${id},"gone":true}`);
		const r = await member();
		expect(r.code).toBe(3);
	}, 30_000);

	test('pin for F8a: a caller whose cwd holds ", \\ and a newline reaches pi-guard as one line with the cwd intact', async () => {
		const odd = path.join(root, 'we"ird\\na\nme');
		fs.mkdirSync(odd);
		const before = lines.length;
		const r = await member(["-x"], odd);
		expect(r.code).toBe(3);
		expect(lines.length).toBe(before + 1);
		const req = JSON.parse(lines.at(-1) as string) as { cwd: string };
		expect(Buffer.from(req.cwd, "base64").toString()).toBe(odd);
	}, 30_000);
});

describe.if(!!compiler)("peer identity at the relay (review F8d; real build, real sandbox-exec)", () => {
	const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgdi-"));
	const home = path.join(top, "h");
	const root = path.join(home, "proj");
	fs.mkdirSync(root, { recursive: true });
	const env = { root, home, cdpath: false, scratch: [] as string[] };
	const RUN = "toolu_05-eeee5555";
	const relays: ReturnType<typeof Bun.spawn>[] = [];
	afterAll(() => {
		for (const r of relays) {
			r.kill("SIGCONT");
			(r.stdin as { end?(): void }).end?.();
		}
		fs.rmSync(top, { recursive: true, force: true });
	});
	let bin = "";
	test("setup: build; --probe names the check in use", async () => {
		const built = await buildDoor(doorPlaces(env, "probe"));
		expect(built.ok).toBe(true);
		if (!built.ok) return;
		bin = built.path;
		const probe = Bun.spawnSync([bin, "--probe"]).stdout.toString().trim();
		expect(["token", "pid"]).toContain(probe);
		console.log(`note: guard-door --probe on this machine: ${probe}`);
	}, 30_000);
	for (const mode of ["default", "pid"] as const) {
		test(`${mode} check: the right run is let in; a caller that wrote its line and died before the relay read it is refused, with no line`, async () => {
			const places = doorPlaces(env, `peer-${mode}`);
			const m = markerOf(places, RUN);
			fs.mkdirSync(path.dirname(m), { recursive: true });
			fs.writeFileSync(m, "");
			fs.mkdirSync(path.dirname(places.socket), { recursive: true, mode: 0o700 });
			fs.writeFileSync(places.control, "");
			const sb = path.join(top, `${mode}.sb`);
			fs.writeFileSync(sb, seatbeltProfile({ ...buildPolicy(env, { caches: false, processEnv: {} }), door: { socket: places.socket, marker: m, markerRoot: path.dirname(places.markers), shims: places.shims, waitMs: 10_000 } }, `PG-${RUN}`));
			const relay = Bun.spawn([bin, "--relay", places.socket, places.markers, places.control, ...(mode === "pid" ? ["pid"] : [])], { stdin: "pipe", stdout: "pipe", stderr: "pipe" });
			relays.push(relay);
			const lines: string[] = [];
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
						const req = JSON.parse(line) as { id?: number };
						if (req.id) (relay.stdin as { write(s: string): void; flush?(): void }).write(`${req.id} x 3\n`), (relay.stdin as { flush?(): void }).flush?.();
					}
				}
			})();
			const until = Date.now() + 3000;
			while (!lines.length && Date.now() < until) await Bun.sleep(10);
			expect(lines[0]).toContain('"ready":true');
			const boxed = () => Bun.spawn(["/usr/bin/sandbox-exec", "-f", sb, bin, "ps"], { cwd: root, env: { PATH: "/usr/bin:/bin", PI_GUARD_DOOR: places.socket, PI_GUARD_RUN: RUN, PI_GUARD_DOOR_WAIT_MS: "10000" }, stdout: "pipe", stderr: "pipe" });
			expect(await boxed().exited).toBe(3);
			expect(lines.length).toBe(2);
			// The relay stops; the caller connects (the backlog takes it), writes its line and is killed; the relay goes on.
			relay.kill("SIGSTOP");
			try {
				const dead = boxed();
				await Bun.sleep(400);
				dead.kill("SIGKILL");
				await dead.exited;
			} finally {
				relay.kill("SIGCONT");
			}
			await Bun.sleep(400);
			expect(lines.length).toBe(2);
			// And the relay still serves the next member call.
			expect(await boxed().exited).toBe(3);
			expect(lines.length).toBe(3);
		}, 30_000);
	}
});

describe.if(!!compiler)("review 2, finding 1: request lines of any shape fit the relay's JSON line (real relay, ASan when clang has it)", () => {
	const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgdz-"));
	const home = path.join(top, "h");
	const root = path.join(home, "proj");
	fs.mkdirSync(root, { recursive: true });
	const env = { root, home, cdpath: false, scratch: [] as string[] };
	const places = doorPlaces(env, "size-session");
	const RUN = "toolu_06-ffff6666";
	const sb = path.join(top, "p.sb");
	let relay: ReturnType<typeof Bun.spawn> | undefined;
	let relayErr = "";
	const lines: string[] = [];
	afterAll(() => {
		(relay?.stdin as { end?(): void } | undefined)?.end?.();
		fs.rmSync(top, { recursive: true, force: true });
	});
	/**
	 * A boxed nc sends the request line from a file (it may be near MAX_REQ, past what argv holds) and prints the frames.
	 * Its stdin stays open (nc stops at stdin's end) until the relay closes the connection after the exit frame.
	 */
	const send = async (line: string) => {
		const f = path.join(root, "req.txt");
		fs.writeFileSync(f, `${line}\n`);
		const p = Bun.spawn(["/usr/bin/sandbox-exec", "-f", sb, "/bin/bash", "-c", `(cat ${f}; sleep 10) | /usr/bin/nc -U ${places.socket}`], { cwd: root, env: { PATH: "/usr/bin:/bin" }, stdout: "pipe", stderr: "ignore" });
		const reader = (p.stdout as ReadableStream<Uint8Array>).getReader();
		let out = "";
		for (;;) {
			const { value, done } = await reader.read();
			if (done) break;
			out += new TextDecoder().decode(value);
			if (/(^|\n)x \d+\n/.test(out)) break;
		}
		p.kill("SIGKILL");
		await p.exited;
		return { out };
	};
	const lastReq = () => JSON.parse(lines.at(-1) as string) as { id?: number; argv?: string[] };

	test("setup: an ASan build of the relay (else the normal build) listens", async () => {
		const clang = compiler as string;
		const sdk = Bun.spawnSync(["/usr/bin/xcrun", "--show-sdk-path"]).stdout.toString().trim();
		const dir = path.join(top, "asan");
		fs.mkdirSync(dir);
		let bin = path.join(dir, "guard-door");
		const asan = Bun.spawnSync([clang, "-isysroot", sdk, "-fsanitize=address", "-fno-omit-frame-pointer", "-g", "-O1", "-o", bin, DOOR_SOURCE]);
		if (asan.exitCode !== 0) {
			console.log("note: no ASan build here; the normal build runs the request-size tests");
			const built = await buildDoor(places);
			expect(built.ok).toBe(true);
			if (!built.ok) return;
			bin = built.path;
		}
		const m = markerOf(places, RUN);
		fs.mkdirSync(path.dirname(m), { recursive: true });
		fs.writeFileSync(m, "");
		fs.mkdirSync(path.dirname(places.socket), { recursive: true, mode: 0o700 });
		fs.writeFileSync(places.control, "");
		fs.writeFileSync(sb, seatbeltProfile({ ...buildPolicy(env, { caches: false, processEnv: {} }), door: { socket: places.socket, marker: m, markerRoot: path.dirname(places.markers), shims: places.shims, waitMs: 10_000 } }, `PG-${RUN}`));
		relay = Bun.spawn([bin, "--relay", places.socket, places.markers, places.control], { stdin: "pipe", stdout: "pipe", stderr: "pipe", env: { ...process.env, ASAN_OPTIONS: "detect_leaks=0:abort_on_error=1" } });
		void new Response(relay.stderr as ReadableStream).text().then((t) => void (relayErr = t));
		const sink = relay.stdin as { write(s: string): void; flush?(): void };
		const reader = (relay.stdout as ReadableStream<Uint8Array>).getReader();
		void (async () => {
			let buf = "";
			const dec = new TextDecoder();
			for (;;) {
				const { value, done } = await reader.read();
				if (done) return;
				buf += dec.decode(value, { stream: true });
				let i: number;
				while ((i = buf.indexOf("\n")) >= 0) {
					const line = buf.slice(0, i);
					buf = buf.slice(i + 1);
					lines.push(line);
					try {
						const r = JSON.parse(line) as { id?: number; argv?: string[] };
						if (r.id && r.argv) sink.write(`${r.id} x 3\n`), sink.flush?.();
					} catch {}
				}
			}
		})();
		const until = Date.now() + 5000;
		while (!lines.includes('{"ready":true}') && Date.now() < until) await Bun.sleep(10);
		expect(lines).toContain('{"ready":true}');
	}, 60_000);

	const cases: [string, string[]][] = [
		["2000 empty words", ["ps", ...Array<string>(2000).fill("")]],
		["one long word (700 KiB of base64)", ["ps", "x".repeat(525 << 10)]],
		["empty and short words mixed, near the 1 MiB request cap", ["ps", ...Array.from({ length: 60_000 }, (_, i) => (i % 2 ? "" : "abcdefghijkl"))]],
		["one empty word only", [""]],
	];
	for (const [name, argv] of cases) {
		test(`${name}: one JSON line with every word intact; the relay lives on`, async () => {
			const before = lines.length;
			const line = `${RUN} ${argv.map((a) => Buffer.from(a).toString("base64")).join(" ")}`;
			expect(line.length).toBeLessThan(1 << 20);
			const r = await send(line);
			expect(relay?.exitCode ?? null).toBe(null);
			expect(relayErr).not.toContain("AddressSanitizer");
			expect(r.out).toContain("x 3");
			expect(lines.length).toBe(before + 1);
			const req = lastReq();
			expect(req.argv?.length).toBe(argv.length);
			expect(req.argv?.map((a) => Buffer.from(a, "base64").toString())).toEqual(argv);
		}, 30_000);
	}
	test("a request of nothing but spaces up to the cap (about a million empty words): served or refused, never past the buffer", async () => {
		const before = lines.length;
		const r = await send(`${RUN} ${Buffer.from("ps").toString("base64")}${" ".repeat((1 << 20) - 64)}`);
		expect(relay?.exitCode ?? null).toBe(null);
		expect(relayErr).not.toContain("AddressSanitizer");
		expect(r.out.length).toBeGreaterThan(0);
		if (lines.length > before) expect(lastReq().argv?.length).toBe((1 << 20) - 64 + 1);
	}, 30_000);
});
