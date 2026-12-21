/** T23 P2.1 Task 1: door places, the content-hashed build, the relay's run-id check (SPEC-boundary I.door, V37). */
import { afterAll, describe, expect, test } from "bun:test";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildPolicy, containsNever, neverWritten } from "../src/box/policy.ts";
import { runIdOf } from "../src/box/run.ts";
import { buildDoor, DOOR_SOURCE, execRunner, findCompiler, NO_COMPILER, type Runner } from "../src/door/build.ts";
import { controlOf, DOOR_HOME_REL, doorJobDir, doorPlaces, JOB_DIR, jobLogOf, jobMarkerOf, jobRecordOf, MARKER_HOME_REL, markerOf, RUN_ID, SUN_PATH_MAX } from "../src/door/places.ts";
import { within } from "../src/effects.ts";

const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "door-build-")));
afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
let n = 0;
const fixtureHome = () => {
	const home = path.join(top, `h${n++}`);
	fs.mkdirSync(path.join(home, "proj"), { recursive: true });
	return home;
};

describe("doorPlaces (D2)", () => {
	test("the socket path fits sun_path for a 40-char home; bin, s and p are under DOOR_HOME; markers are not", () => {
		const home = `/Users/${"x".repeat(40 - "/Users/".length)}`;
		expect(home.length).toBe(40);
		const p = doorPlaces({ home }, "019b3c4e-7d2a-7c11-9a0f-0123456789ab");
		expect(Buffer.byteLength(p.socket)).toBeLessThan(SUN_PATH_MAX);
		expect(p.home).toBe(path.join(home, DOOR_HOME_REL));
		for (const d of [p.bin, p.socket, p.shims, p.log]) expect(within(d, p.home)).toBe(true);
		expect(within(p.markers, path.join(home, MARKER_HOME_REL))).toBe(true);
		expect(within(p.markers, p.home) || within(p.control, p.home)).toBe(false);
		expect(within(markerOf(p, "run-1"), p.markers)).toBe(true);
	});
	test("two session ids with the same first chars get different sockets", () => {
		const a = doorPlaces({ home: "/h" }, "019b3c4e-0000-7000-8000-000000000001");
		const b = doorPlaces({ home: "/h" }, "019b3c4e-0000-7000-8000-000000000002");
		expect(a.socket).not.toBe(b.socket);
		expect(a.markers).not.toBe(b.markers);
	});
});

describe("the box policy and the door's places (I.never, V37)", () => {
	test("no writable or shared entry is at or above DOOR_HOME or the marker home; DOOR_HOME is never written; neither is hidden", () => {
		const home = fixtureHome();
		const env = { root: path.join(home, "proj"), home, cdpath: false, scratch: ["/private/tmp"] };
		const p = doorPlaces(env, "s1");
		const policy = buildPolicy(env, { caches: false, processEnv: {} });
		const runs = path.join(home, MARKER_HOME_REL);
		for (const w of [...policy.writable, ...policy.shared]) {
			expect([w, within(p.home, w)]).toEqual([w, false]);
			expect([w, within(runs, w), within(p.control, w)]).toEqual([w, false, false]);
		}
		expect(policy.never.some((e) => within(p.home, e))).toBe(true);
		expect(policy.hidden.some((h) => within(p.home, h) || within(runs, h))).toBe(false);
		expect(containsNever(path.dirname(p.home), env)).toBe(true);
	});
	test("the marker home is not under the never entry it shares a prefix with (.local/state/pi-guard vs pi-guard-run)", () => {
		const home = fixtureHome();
		const env = { root: path.join(home, "proj"), home, cdpath: false };
		const p = doorPlaces(env, "s1");
		expect(neverWritten(p.socket, env)).toBe(true);
		expect(neverWritten(markerOf(p, "r1"), env)).toBe(false);
		expect(neverWritten(p.control, env)).toBe(false);
		expect(buildPolicy(env, { caches: false, processEnv: {} }).never.some((e) => within(p.markers, e))).toBe(false);
	});
});

const fakeRunner = (o: { xcode?: number; compile?: (args: string[]) => number; version?: string }) => {
	const calls: string[][] = [];
	const run: Runner = async (cmd, args) => {
		calls.push([cmd, ...args]);
		if (cmd === "/usr/bin/xcode-select") return { code: o.xcode ?? 0, stdout: "/Library/Developer/CommandLineTools\n", stderr: "" };
		if (cmd === "/usr/bin/xcrun") return { code: 0, stdout: args[0] === "--show-sdk-path" ? "/fake/sdk\n" : "/fake/clang\n", stderr: "" };
		if (cmd === "/usr/bin/uname") return { code: 0, stdout: "arm64\n", stderr: "" };
		if (cmd === "/fake/clang" && args[0] === "--version") return { code: 0, stdout: o.version ?? "clang 1\n", stderr: "" };
		if (cmd === "/fake/clang") {
			const out = args[args.indexOf("-o") + 1];
			const code = o.compile?.(args) ?? 0;
			if (code === 0) fs.writeFileSync(out, "#!/bin/sh\n", { mode: 0o755 });
			else fs.writeFileSync(out, "partial");
			return { code, stdout: "", stderr: code ? "error: nope" : "" };
		}
		throw new Error(`unexpected ${cmd}`);
	};
	return { run, calls };
};

describe("findCompiler and buildDoor (D3)", () => {
	test("xcode-select -p failing: no compiler, and /usr/bin/cc is never run", async () => {
		const f = fakeRunner({ xcode: 2 });
		expect(await findCompiler(f.run)).toBeUndefined();
		expect(f.calls.flat().includes("/usr/bin/cc")).toBe(false);
		expect(f.calls.map((c) => c[0])).toEqual(["/usr/bin/xcode-select"]);
	});
	test("otherwise the clang xcrun finds", async () => {
		expect(await findCompiler(fakeRunner({}).run)).toBe("/fake/clang");
	});
	test("same source and version: same folder, built once; a changed source: a new folder", async () => {
		const home = fixtureHome();
		const p = doorPlaces({ home }, "s");
		const src = path.join(home, "door.c");
		fs.writeFileSync(src, "int main(){}\n");
		let compiles = 0;
		const f = fakeRunner({ compile: () => (compiles++, 0) });
		const a = await buildDoor(p, f.run, { source: src });
		const b = await buildDoor(p, f.run, { source: src });
		expect(a.ok && b.ok).toBe(true);
		if (!a.ok || !b.ok) return;
		expect(b.path).toBe(a.path);
		expect(compiles).toBe(1);
		expect(path.dirname(a.path)).toBe(path.join(p.bin, a.hash));
		fs.writeFileSync(src, "int main(){return 1;}\n");
		const c = await buildDoor(p, f.run, { source: src });
		expect(c.ok && c.hash !== a.hash).toBe(true);
		const d = await buildDoor(p, fakeRunner({ version: "clang 2\n" }).run, { source: src });
		expect(d.ok && c.ok && d.hash !== c.hash).toBe(true);
	});
	test("a failed compile: ok false with a reason, nothing at the final name, no temp file left", async () => {
		const home = fixtureHome();
		const p = doorPlaces({ home }, "s");
		const src = path.join(home, "door.c");
		fs.writeFileSync(src, "x\n");
		const r = await buildDoor(p, fakeRunner({ compile: () => 1 }).run, { source: src });
		expect(r.ok).toBe(false);
		const dirs = fs.readdirSync(p.bin);
		expect(dirs.length).toBe(1);
		expect(fs.readdirSync(path.join(p.bin, dirs[0]))).toEqual([]);
		expect(fs.readFileSync(p.log, "utf8")).toContain("error: nope");
	});
	test("no compiler: doors off with the install hint, nothing built", async () => {
		const home = fixtureHome();
		const r = await buildDoor(doorPlaces({ home }, "s"), fakeRunner({ xcode: 1 }).run);
		expect(r).toEqual({ ok: false, why: NO_COMPILER });
	});
});

const realCompiler = process.platform === "darwin" ? await findCompiler(execRunner) : undefined;
if (!realCompiler) console.log(`note: real door build skipped (${process.platform !== "darwin" ? "not macOS" : "no C compiler"})`);

describe.if(!!realCompiler)("the real door build", () => {
	const home = fixtureHome();
	const places = doorPlaces({ home }, "real");
	let bin = "";
	test("builds an executable that prints its build hash", async () => {
		const r = await buildDoor(places);
		expect(r.ok).toBe(true);
		if (!r.ok) return;
		bin = r.path;
		expect(fs.statSync(bin).mode & 0o111).not.toBe(0);
		expect(execFileSync(bin, ["--version"], { encoding: "utf8" }).trim()).toBe(`guard-door ${r.hash}`);
	});
	test("run ids runIdOf makes from real pi tool-call ids pass the relay's check; ., .., a/b and empty fail", () => {
		const ids = ["toolu_01H9Xc3vZ7qQ2mJ5rT8kLpNa", "call_9f8e7d6c5b4a", "call_abc|fc_0123456789abcdef", "functions.bash:0", "-lead", ".dot", "x".repeat(200)];
		for (const id of ids) {
			const run = runIdOf(id);
			expect([id, RUN_ID.test(run)]).toEqual([id, true]);
			expect([id, spawnSync(bin, ["--check-run", run]).status]).toEqual([id, 0]);
		}
		for (const bad of [".", "..", "a/b", "", "-x", "a b", "x".repeat(81)]) expect([bad, spawnSync(bin, ["--check-run", bad]).status]).toEqual([bad, 1]);
	});
});

describe("job places (T24 Task 1, D1, D9)", () => {
	const home = "/Users/someone";
	const env = { root: path.join(home, "proj"), home, cdpath: false };
	const p = doorPlaces(env, "019b3c4e-7d2a-7c11-9a0f-0123456789ab", "abcd");
	test("the session marker is <markers>/.job/probe; its folder and a door job's folder can never be a run id", () => {
		expect(jobMarkerOf(p)).toBe(path.join(p.markers, JOB_DIR, "probe"));
		expect(within(jobMarkerOf(p), p.markers)).toBe(true);
		expect(RUN_ID.test(JOB_DIR)).toBe(false);
		expect(path.dirname(doorJobDir(p, 1))).toBe(p.markers);
		expect(RUN_ID.test(path.basename(doorJobDir(p, 1)))).toBe(false);
		expect(controlOf(p)).toBe(p.control);
	});
	test("the job record and job logs are under DOOR_HOME, which no box writes", () => {
		for (const f of [jobRecordOf(p), jobLogOf(p, "j1")]) {
			expect(within(f, p.home)).toBe(true);
			expect(neverWritten(f, env)).toBe(true);
		}
		expect(jobRecordOf(p)).toBe(p.socket.replace(/\.sock$/, ".jobs"));
		expect(jobLogOf(p, "d1")).toBe(path.join(p.home, "j", path.basename(p.shims), "d1.log"));
	});
});

describe("guard-door's kill loop (T24 Task 1, D2: pid reuse)", () => {
	const src = fs.readFileSync(DOOR_SOURCE, "utf8");
	test("the one kill() re-checks the start time and the predicate right before it, and never signals a group", () => {
		expect(src.match(/\bkill\((?!pid, 0\))/g)?.length).toBe(1);
		expect(src).toMatch(/if \(start_of\(h->pid\) != h->start\) return 0;\s*if \(!flagged_any\([^;]*\)\) return 0;\s*if \(start_of\(h->pid\) != h->start\) return 0;\s*return kill\(h->pid, sig\) == 0;/);
		expect(src).not.toMatch(/killpg|kill\(-/);
	});
	test("flagged() and the relay's member() read an error on the control as not denied (review G1 F3.1)", () => {
		expect(src).toMatch(/"file-write-data", SANDBOX_FILTER_PATH \| SANDBOX_CHECK_NO_REPORT, control\) != 1\) return 0;/);
		expect(src).not.toMatch(/control\) == 0\) return 0;/);
	});
});
