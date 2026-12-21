import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { doorPlaces, jobRecordOf } from "../src/door/places.ts";
import { finishPendingWalks, pendingWalk } from "../src/box/links.ts";
import { ownerFile, probeSocket, sweepStale } from "../src/door/sweep.ts";
import { DoorServer, type RelayProc } from "../src/door/server.ts";
import { PassThrough } from "node:stream";

const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgsw-"));
afterAll(() => fs.rmSync(top, { recursive: true, force: true }));

/** Lays out one start's places as a started DoorServer leaves them (socket file, links, markers, owner record). */
function lay(home: string, session: string, instance: string, owner?: { pid: number; relay?: number }) {
	const p = doorPlaces({ home }, session, instance);
	for (const d of [path.dirname(p.socket), p.shims, path.join(p.markers, "run1")]) fs.mkdirSync(d, { recursive: true });
	fs.writeFileSync(p.socket, "");
	fs.symlinkSync("/bin/echo", path.join(p.shims, "ps"));
	if (owner) fs.writeFileSync(ownerFile(p), JSON.stringify(owner));
	return p;
}
const gone = (p: ReturnType<typeof doorPlaces>) => [p.socket, p.shims, p.markers, ownerFile(p)].every((f) => !fs.existsSync(f));
const kept = (p: ReturnType<typeof doorPlaces>) => [p.socket, p.shims, p.markers].every((f) => fs.existsSync(f));

describe("I.door: a door start sweeps stale door places, never a live session's", () => {
	test("an owner pi that is gone: socket, links, markers and owner record removed; a live owner's kept; own places kept", async () => {
		const home = path.join(top, "a");
		const dead = lay(home, "s-dead", "11111111", { pid: 999_001, relay: 999_002 });
		const live = lay(home, "s-live", "22222222", { pid: 4242 });
		const mine = lay(home, "s-mine", "33333333", { pid: 999_003 });
		const removed = await sweepStale(mine, { alive: (pid) => pid === 4242 });
		expect(gone(dead)).toBe(true);
		expect(kept(live)).toBe(true);
		expect(kept(mine)).toBe(true);
		expect(removed).toEqual([path.basename(dead.shims)]);
	});
	test("no owner record (an older build): removed only when its socket refuses a connect and it is past the grace", async () => {
		const home = path.join(top, "b");
		const mine = lay(home, "s-mine", "44444444", { pid: process.pid });
		const old = lay(home, "s-old", "55555555");
		const young = lay(home, "s-young", "66666666");
		const listening = lay(home, "s-listen", "77777777");
		fs.rmSync(listening.socket);
		const srv = net.createServer().listen(listening.socket);
		await new Promise((r) => srv.once("listening", r));
		const past = new Date(Date.now() - 10 * 60_000);
		for (const p of [old, listening]) for (const f of [p.socket, p.shims, p.markers]) fs.utimesSync(f, past, past);
		await sweepStale(mine, { alive: () => true, graceMs: 60_000 });
		srv.close();
		expect(gone(old)).toBe(true);
		expect(kept(young)).toBe(true);
		expect(fs.existsSync(listening.shims)).toBe(true);
	});
	test("review P2.2 F18: an inconclusive probe (timeout, permission, resources) keeps a name; an owner that wrote its record during the probe decides", async () => {
		const home = path.join(top, "f18");
		const mine = lay(home, "s-mine", "abababab", { pid: process.pid });
		const unsure = lay(home, "s-unsure", "cdcdcdcd");
		const late = lay(home, "s-late", "efefefef");
		const past = new Date(Date.now() - 10 * 60_000);
		for (const p of [unsure, late]) for (const f of [p.socket, p.shims, p.markers]) fs.utimesSync(f, past, past);
		const probe = async (sock: string) => {
			if (sock === unsure.socket) return "unknown" as const;
			// The owner of "late" writes its record while the probe waits: a live pi.
			fs.writeFileSync(ownerFile(late), JSON.stringify({ pid: 4242 }));
			return "gone" as const;
		};
		expect(await sweepStale(mine, { alive: (pid) => pid === 4242 || pid === process.pid, graceMs: 60_000, probe })).toEqual([]);
		expect(kept(unsure)).toBe(true);
		expect(kept(late)).toBe(true);
	});
	test("review P2.2 F18: probeSocket: a listener is live; no socket, a plain file or a refused connect is gone", async () => {
		const dir = path.join(top, "probe");
		fs.mkdirSync(dir, { recursive: true });
		const sock = path.join(dir, "l.sock");
		const srv = net.createServer().listen(sock);
		await new Promise((r) => srv.once("listening", r));
		expect(await probeSocket(sock)).toBe("live");
		srv.close();
		await new Promise((r) => setTimeout(r, 20));
		expect(await probeSocket(path.join(dir, "none.sock"))).toBe("gone");
		fs.writeFileSync(path.join(dir, "file.sock"), "");
		expect(await probeSocket(path.join(dir, "file.sock"))).toBe("gone");
	});
	test("names that are not door places, and the control file, are never touched", async () => {
		const home = path.join(top, "c");
		const mine = lay(home, "s-mine", "88888888", { pid: process.pid });
		fs.writeFileSync(mine.control, "");
		const other = path.join(path.dirname(mine.shims), "not-a-door");
		fs.mkdirSync(other);
		const past = new Date(Date.now() - 10 * 60_000);
		fs.utimesSync(other, past, past);
		await sweepStale(mine, { alive: () => false, graceMs: 0 });
		expect(fs.existsSync(other)).toBe(true);
		expect(fs.existsSync(mine.control)).toBe(true);
	});
	test("DoorServer.start no longer sweeps (T24, review G1 F4.5: the session start sweeps after its leftover check), and writes its owner record (pi pid, start)", async () => {
		const home = path.join(top, "d");
		const dead = lay(home, "s-dead", "99999999", { pid: 999_004 });
		const p = doorPlaces({ home }, "s-new", "aaaaaaaa");
		const stdin = new PassThrough();
		const stdout = new PassThrough();
		let exitFn: (() => void) | undefined;
		const proc: RelayProc = { stdin, stdout, kill: () => exitFn?.(), once: (_e, fn) => void (exitFn = fn) };
		const server = new DoorServer({ binary: "/bin/echo", places: p, spawnRelay: () => proc, alive: (pid) => pid === process.pid, ownerStart: "1700000000.000001", hooks: { ctx: () => undefined, ask: async () => "no-ui" } });
		const started = server.start();
		setTimeout(() => stdout.write('{"ready":true}\n'), 20);
		expect(await started).toBe(true);
		expect(kept(dead)).toBe(true);
		expect(JSON.parse(fs.readFileSync(ownerFile(p), "utf8"))).toMatchObject({ pid: process.pid, start: "1700000000.000001" });
		server.stop();
		expect(fs.existsSync(ownerFile(p))).toBe(false);
	});
});
describe("T24 Task 6 (D8, D9): places a job still needs", () => {
	const relay = () => {
		const stdin = new PassThrough();
		const stdout = new PassThrough();
		let exitFn: (() => void) | undefined;
		const proc: RelayProc = { stdin, stdout, kill: () => exitFn?.(), once: (_e, fn) => void (exitFn = fn) };
		return { proc, stdout, exit: () => exitFn?.() };
	};
	test("stop({ keepMarkers: true }) keeps the markers folder, owner record and job record; a plain stop removes all three", async () => {
		const home = path.join(top, "k");
		for (const keep of [true, false]) {
			const p = doorPlaces({ home }, `s-${keep}`, keep ? "aaaaaaa1" : "aaaaaaa2");
			const r = relay();
			const server = new DoorServer({ binary: "/bin/echo", places: p, spawnRelay: () => r.proc, hooks: { ctx: () => undefined, ask: async () => "no-ui" } });
			const started = server.start();
			setTimeout(() => r.stdout.write('{"ready":true}\n'), 20);
			expect(await started).toBe(true);
			fs.mkdirSync(path.join(p.markers, ".job"), { recursive: true });
			fs.writeFileSync(jobRecordOf(p), "{}");
			server.stop({ keepMarkers: keep });
			expect([fs.existsSync(p.markers), fs.existsSync(ownerFile(p)), fs.existsSync(jobRecordOf(p)), fs.existsSync(p.shims)]).toEqual([keep, keep, keep, false]);
		}
	});
	test("a relay that exits on its own keeps the markers when keepMarkers says so", async () => {
		const home = path.join(top, "x");
		const p = doorPlaces({ home }, "s-x", "aaaaaaa3");
		const r = relay();
		const server = new DoorServer({ binary: "/bin/echo", places: p, spawnRelay: () => r.proc, keepMarkers: () => true, hooks: { ctx: () => undefined, ask: async () => "no-ui" } });
		const started = server.start();
		setTimeout(() => r.stdout.write('{"ready":true}\n'), 20);
		expect(await started).toBe(true);
		r.exit();
		expect([fs.existsSync(p.markers), fs.existsSync(ownerFile(p))]).toEqual([true, true]);
	});
	test("sweepStale keeps a gone owner's places while its job record stands and no leftover check let it go; removes .jobs and j/<name> when it does", async () => {
		const home = path.join(top, "j");
		const mine = lay(home, "s-mine", "44444444", { pid: process.pid });
		const dead = lay(home, "s-dead", "55555555", { pid: 999_005 });
		fs.writeFileSync(jobRecordOf(dead), "{}");
		const name = path.basename(dead.shims);
		const log = path.join(dead.home, "j", name);
		fs.mkdirSync(log, { recursive: true });
		expect(await sweepStale(mine, { alive: () => false, graceMs: 0 })).toEqual([]);
		expect(kept(dead)).toBe(true);
		expect(await sweepStale(mine, { alive: () => false, graceMs: 0, keep: (n) => n === name })).toEqual([]);
		expect(await sweepStale(mine, { alive: () => false, graceMs: 0, keep: () => false })).toEqual([name]);
		expect(gone(dead) && !fs.existsSync(jobRecordOf(dead)) && !fs.existsSync(log)).toBe(true);
	});
	test("finishPendingWalks skips a walk its skip hook claims (a live owner) and settles the rest", async () => {
		const dir = path.join(top, "w");
		const root = path.join(top, "wroot");
		fs.mkdirSync(root, { recursive: true });
		pendingWalk(dir, "r-live", { roots: [root], places: [], owner: { pid: process.pid, start: "1.000000" } });
		pendingWalk(dir, "r-old", { roots: [root], places: [] });
		await finishPendingWalks(dir, async () => ({ restored: [], failed: [] }), { skip: (w) => w.owner?.pid === process.pid });
		expect(fs.readdirSync(dir).filter((n) => n.endsWith(".walk"))).toEqual(["r-live.walk"]);
	});
});
