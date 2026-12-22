/**
 * T24 P3.2 Task 10 (SPEC-boundary I.job, I.keep, V23, V33, V40): the door-job verdict, program facts and the allow-all
 * profile. Real sandbox-exec, codesign and a compiled guard-door where a test needs them; skipped with a note off macOS
 * or with no C compiler. Every process a test starts is stopped by pid in afterEach.
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import { PassThrough } from "node:stream";
import os from "node:os";
import path from "node:path";
import { crossingKey, KEEP } from "../src/boundary.ts";
import { scanJobs, jobRunOf, stopJobs } from "../src/box/jobs.ts";
import { buildDoor, execRunner, findCompiler } from "../src/door/build.ts";
import { appSandboxOf, DOOR_JOB_FACTS, doorJobFacts, doorJobFiles, doorJobFromFacts, doorJobKey, doorJobProfile, doorJobVerdict, type ProgramFacts, programFacts, sameProgram, TART_RUN_JOB, TART_RUN_WHY, tartRunOf } from "../src/door/job.ts";
import { neverWrittenPaths } from "../src/box/policy.ts";
import { doorJobDir, doorPlaces, jobMarkerOf } from "../src/door/places.ts";
import { type DoorAnswer, type DoorCard, DoorServer, readJobLog, type RelayProc } from "../src/door/server.ts";
import { type DoorCall, type DoorCtx, doorVerdict } from "../src/door/verdict.ts";
import type { Env } from "../src/effects.ts";
import { doorRefusals, REFUSAL_HOST } from "./fixtures/door-refusals.ts";

const compiler = process.platform === "darwin" ? await findCompiler(execRunner) : undefined;
if (!compiler) console.log(`note: door-job tests that build or sandbox skipped (${process.platform !== "darwin" ? "not macOS" : "no C compiler"})`);
const FIXTURE = path.join(import.meta.dir, "fixtures", "jobs");

const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "door-job-")));
afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
const home = path.join(top, "home");
const root = path.join(home, "proj");
fs.mkdirSync(root, { recursive: true });
fs.writeFileSync(path.join(root, "tool"), "#!/bin/sh\n", { mode: 0o755 });
/** Built fixtures live outside every folder the box may write (not the session folder, not /private/tmp). */
const binDir = path.join(top, "bin");
fs.mkdirSync(binDir);
const env: Env = { root, home, cdpath: false, scratch: ["/private/tmp"] };
const RUN = "toolu_dj-0000aaaa";
const ctxOf = (o: Partial<DoorCtx> = {}): DoorCtx => ({
	env,
	boundary: { folders: [{ path: root, undo: true, from: "start" }] },
	rules: [],
	marked: false,
	answers: new Map(),
	refused: new Set(),
	inflight: new Set([RUN]),
	resolve: (p) => (path.isAbsolute(p) ? (fs.existsSync(p) ? fs.realpathSync(p) : undefined) : (REFUSAL_HOST[p] ?? (fs.existsSync(path.join(binDir, p)) ? fs.realpathSync(path.join(binDir, p)) : undefined))),
	exists: (p) => fs.existsSync(p),
	...o,
});
const call = (argv: string[]): DoorCall => ({ run: RUN, pid: 1, cwd: root, argv });
const pf = (real: string, o: Partial<ProgramFacts> = {}): ProgramFacts => ({ real, dev: 1, ino: 2, size: 3, mtimeMs: 4, mode: 0o100755, sha256: "ab", appSandbox: false, ...o });
const ready = { jobsReady: true, hasUI: true };
const jv = (argv: string[], o: { ctx?: Partial<DoorCtx>; program?: ProgramFacts | null; jobsReady?: boolean; hasUI?: boolean } = {}) => {
	const ctx = ctxOf(o.ctx);
	const real = ctx.resolve(argv[0] ?? "");
	const program = o.program === null ? undefined : (o.program ?? (real ? pf(real) : undefined));
	return doorJobVerdict(call(argv), ctx, { ...ready, ...(program ? { program } : {}), ...(o.jobsReady !== undefined ? { jobsReady: o.jobsReady } : {}), ...(o.hasUI !== undefined ? { hasUI: o.hasUI } : {}) });
};
const why = (v: ReturnType<typeof jv>) => (v.kind === "refuse" ? v.why : v.kind);

const pids = new Set<number>();
afterEach(() => {
	for (const pid of pids)
		try {
			process.kill(pid, "SIGKILL");
		} catch {}
	pids.clear();
});
let forker = "";
let selfbox = "";
beforeAll(() => {
	if (!compiler) return;
	forker = path.join(binDir, "forker");
	selfbox = path.join(binDir, "selfbox");
	Bun.spawnSync(["/usr/bin/xcrun", "clang", "-O2", "-o", forker, path.join(FIXTURE, "forker.c")]);
	Bun.spawnSync(["/usr/bin/xcrun", "clang", "-O2", "-o", selfbox, path.join(FIXTURE, "selfbox.c")]);
});

describe("door-job verdict (I.job, V23): refused before start", () => {
	test("1: a setuid program (a temp copy with mode 4755, and /bin/ps by its real path), sandbox-exec, the app-sandbox entitlement and an unreadable answer are refused", async () => {
		const copy = path.join(binDir, "suidcopy");
		fs.copyFileSync("/bin/echo", copy);
		fs.chmodSync(copy, 0o4755);
		const st = fs.statSync(copy);
		if ((st.mode & 0o4000) === 0) console.log("note: chmod 4755 did not set the setuid bit here; the copy case is skipped");
		else {
			const facts = await programFacts(copy, async () => false);
			expect(why(jv([copy], { program: facts }))).toContain("setuid or setgid");
		}
		const ps = await programFacts("/bin/ps");
		expect(ps.mode & 0o4000).not.toBe(0);
		expect(why(jv(["/bin/ps", "aux"], { program: ps }))).toContain("setuid or setgid");
		expect(jv(["/usr/bin/sandbox-exec", "-p", "(version 1)", "/usr/bin/true"]).kind).toBe("refuse");
		// By real path under another name (a link the plain door does not refuse by name) it is still refused.
		fs.symlinkSync("/usr/bin/sandbox-exec", path.join(binDir, "sx"));
		expect(jv(["sx", "-p", "(version 1)", "/usr/bin/true"]).kind).toBe("refuse");
		const xml = fs.readFileSync(path.join(FIXTURE, "appsandbox.xml"), "utf8");
		expect(appSandboxOf(0, xml, "")).toBe(true);
		expect(why(jv(["ls", "-l"], { program: pf("/bin/ls", { appSandbox: true }) }))).toContain("puts itself in a sandbox");
		expect(why(jv(["ls", "-l"], { program: pf("/bin/ls", { appSandbox: "unknown" }) }))).toContain("could not read /bin/ls's entitlements");
		// Facts that could not be read at all: refused (fail closed).
		expect(why(jv(["ls", "-l"], { program: null }))).toContain("could not read /bin/ls");
	});
	test("OQ16: codesign's answers, as measured (empty: none; plist: the key with <true/>; unsigned: none; else unknown)", async () => {
		expect(appSandboxOf(0, "", "Executable=/bin/echo\n")).toBe(false);
		expect(appSandboxOf(0, "<?xml?><plist version=\"1.0\"><dict><key>com.apple.security.app-sandbox</key><false/></dict></plist>", "")).toBe(false);
		expect(appSandboxOf(0, "<plist><dict><key>com.apple.security.network.client</key><true/></dict></plist>", "")).toBe(false);
		expect(appSandboxOf(1, "", "x: code object is not signed at all\n")).toBe(false);
		expect(appSandboxOf(1, "", "x: No such file or directory\n")).toBe("unknown");
		expect(appSandboxOf(0, "garbage", "")).toBe("unknown");
		expect(appSandboxOf(-1, "", "")).toBe("unknown");
		if (process.platform === "darwin") {
			expect((await programFacts("/bin/echo")).appSandbox).toBe(false);
			const unsigned = path.join(binDir, "unsigned");
			fs.writeFileSync(unsigned, "#!/bin/sh\n", { mode: 0o755 });
			expect((await programFacts(unsigned)).appSandbox).toBe(false);
		}
	});
	test("2, review G1 F6.3 (TART_RUN_JOB on, owner 2026-12-22): tart run in any spelling is a door job with a card (the switch off: z3 DOOR_JOB_SMT, dafny tartOk); tart list is no tart run", () => {
		expect(TART_RUN_JOB).toBe(true);
		const fakeTart = path.join(binDir, "tart");
		fs.writeFileSync(fakeTart, "#!/bin/sh\n", { mode: 0o755 });
		for (const argv of [["tart", "run", "mac_jr"], [fakeTart, "run", "x"], ["TART", "run", "x"], ["tart", "--dir", "y", "run", "x"]]) {
			expect([argv.join(" "), jv(argv).kind]).toEqual([argv.join(" "), "card"]);
			expect(tartRunOf(argv, argv[0] === fakeTart ? fakeTart : undefined)).toBe(true);
		}
		expect(TART_RUN_WHY).toContain("tart run");
		expect(tartRunOf(["tart", "list"], "/opt/homebrew/bin/tart")).toBe(false);
		expect(tartRunOf(["tart", "ip", "mac_jr"], undefined)).toBe(false);
		expect(tartRunOf(["tart", "--version"], undefined)).toBe(false);
		expect(tartRunOf(["vm", "run"], "/opt/homebrew/Cellar/tart/2/bin/tart")).toBe(true);
		expect(jv(["tart", "list"]).kind).toBe("card");
	});
	test("3, review G1 F6.1: every plain-door refusal is a door-job refusal with the same line; the helper and the built-in doors are refused too", () => {
		for (const c of doorRefusals(root, home)) {
			const plain = doorVerdict(call(c.argv), ctxOf());
			const job = jv(c.argv);
			expect([c.what, job.kind]).toEqual([c.what, "refuse"]);
			if (c.plainRefuses) expect([c.what, why(job)]).toEqual([c.what, plain.kind === "refuse" ? plain.why : "plain did not refuse"]);
			else expect([c.what, why(job)]).toEqual([c.what, "pi-guard: pgrep is the process-list helper, which cannot run as a door job"]);
		}
	});
	test("not in flight (a job's later call), jobs off, no person, and a key refused this session (V33) are refused", () => {
		expect(why(jv(["ls", "-l"], { ctx: { inflight: new Set() } }))).toContain("/guard jobs lists the jobs");
		expect(why(jv(["ls", "-l"], { jobsReady: false }))).toContain("door jobs are off");
		expect(why(jv(["ls", "-l"], { hasUI: false }))).toContain("no person is present");
		const key = doorJobKey("/bin/ls", ["-l"]);
		expect(key).toBe(crossingKey({ kind: "door-job", program: "/bin/ls", args: ["-l"] }));
		expect(why(jv(["ls", "-l"], { ctx: { refused: new Set([key]) } }))).toContain("not asked again");
		// The door-job key is its own: a door job refused does not refuse the plain call, and the plain key is not the job's.
		expect(doorVerdict(call(["ls", "-l"]), ctxOf({ refused: new Set([key]) })).kind).toBe("card");
		expect(KEEP["door-job"]).toEqual({ card: "once", standing: false });
	});
});

describe("door-job verdict: a card every time (I.keep)", () => {
	test.if(!!compiler)("4: a plain host program (forker, compiled outside the session's folders) is a card; a secret-marked session gets a card too, never a run", async () => {
		const facts = await programFacts(forker);
		expect(facts.appSandbox).toBe(false);
		const v = jv([forker, "5"], { program: facts });
		expect(v).toEqual({ kind: "card", key: doorJobKey(forker, ["5"]), program: forker, argv: [forker, "5"] });
		expect(jv([forker, "5"], { program: facts, ctx: { marked: true } }).kind).toBe("card");
		// An answer in scope under either key never makes it a run.
		const answers = new Map<string, "once" | "session">([[doorJobKey(forker, ["5"]), "session"], [crossingKey({ kind: "door", program: forker, args: ["5"] }), "session"]]);
		expect(jv([forker, "5"], { program: facts, ctx: { answers } }).kind).toBe("card");
	});
	test("every fact combination gives refuse or card, never a run; any plain-door refusal is a door-job refusal", () => {
		const base = doorJobFacts(call(["ls", "-l"]), ctxOf(), { ...ready, program: pf("/bin/ls") }).facts;
		expect(doorJobFromFacts(base)).toBe("card");
		for (let bits = 0; bits < 1 << DOOR_JOB_FACTS.length; bits++) {
			const f = { ...base, ...Object.fromEntries(DOOR_JOB_FACTS.map((k, i) => [k, ((bits >> i) & 1) === 1])) };
			expect(["refuse", "card"]).toContain(doorJobFromFacts(f, true));
			expect(doorJobFromFacts({ ...f, door: { ...f.door, member: false } })).toBe("refuse");
		}
	});
});

describe("program facts (V40)", () => {
	test("5: sameProgram is false when any of real path, dev, ino, size, mtime, mode, sha256 or entitlements differ", () => {
		const a = pf("/bin/ls");
		expect(sameProgram(a, { ...a })).toBe(true);
		for (const d of [{ real: "/bin/cat" }, { dev: 9 }, { ino: 9 }, { size: 9 }, { mtimeMs: 9 }, { mode: 0o104755 }, { sha256: "cd" }, { appSandbox: true as const }, { appSandbox: "unknown" as const }]) expect([d, sameProgram(a, { ...a, ...d })]).toEqual([d, false]);
	});
	test("programFacts reads a regular file only, with its hash", async () => {
		const f = path.join(binDir, "plainfile");
		fs.writeFileSync(f, "abc", { mode: 0o755 });
		const x = await programFacts(f, async () => false);
		expect(x.sha256).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
		expect(x.size).toBe(3);
		fs.symlinkSync(f, path.join(binDir, "alink"));
		expect(programFacts(path.join(binDir, "alink"), async () => false)).rejects.toThrow("not a regular file");
	});
});

describe.if(!!compiler)("the allow-all profile under real sandbox-exec (D10, review G1)", () => {
	const places = doorPlaces({ home: path.join(top, "h2") }, "door-job-profile");
	// Owner 2026-12-22: a door job is refused writes to the never-written list (pi-guard's own state, startup files, pi's code).
	const never = neverWrittenPaths({ home: path.join(top, "h2") } as Env);
	const markerRoot = path.dirname(places.markers);
	const sessionControl = places.control;
	const sessionMarker = jobMarkerOf(places);
	let bin = "";
	const mkPlace = (n: number) => {
		const f = doorJobFiles(doorJobDir(places, n));
		fs.mkdirSync(f.dir, { recursive: true, mode: 0o700 });
		fs.writeFileSync(f.marker, "", { mode: 0o600 });
		fs.writeFileSync(f.control, "", { mode: 0o600 });
		fs.writeFileSync(f.profile, doorJobProfile(markerRoot, f.marker, `d${n}`, never));
		return f;
	};
	beforeAll(async () => {
		fs.mkdirSync(path.dirname(sessionMarker), { recursive: true });
		fs.writeFileSync(sessionControl, "", { mode: 0o600 });
		fs.writeFileSync(sessionMarker, "", { mode: 0o400 });
		const built = await buildDoor(places);
		if (built.ok) bin = built.path;
	}, 60_000);

	test("6: the profile text: allow default, one deny on the whole marker root with the job's mark, file-write-data on its own marker only", () => {
		const f = doorJobFiles(doorJobDir(places, 7));
		// Gemini review #4: each folder above the marker root, up to and without /, as a literal deny.
		const above: string[] = [];
		for (let d = path.dirname(markerRoot); d !== "/"; d = path.dirname(d)) above.push(`(deny file-write* (literal "${d}") (with message "PG-d7"))\n`);
		expect(doorJobProfile(markerRoot, f.marker, "d7", [])).toBe(`(version 1)\n(allow default)\n(deny file-write* (subpath "${markerRoot}") (with message "PG-d7"))\n${above.join("")}(allow file-write-data (literal "${f.marker}"))\n`);
	});
	test("6a (owner 2026-12-22): the profile text with a never list: a subpath deny per entry, a literal deny per folder above it not already denied", () => {
		const f = doorJobFiles(doorJobDir(places, 8));
		const text = doorJobProfile(markerRoot, f.marker, "d8", ["/n/a/b", "/n/a/b", "/n/c"]);
		expect(text).toContain('(deny file-write* (subpath "/n/a/b") (with message "PG-d8"))\n(deny file-write* (subpath "/n/c") (with message "PG-d8"))\n(deny file-write* (literal "/n/a") (with message "PG-d8"))\n(deny file-write* (literal "/n") (with message "PG-d8"))\n(allow file-write-data');
		expect(text.split('(subpath "/n/a/b")').length).toBe(2);
	});
	test("6b (owner 2026-12-22): under it the never-written list cannot be written, created, removed or renamed away; files elsewhere in home still can", () => {
		const home = path.join(top, "h2");
		const state = path.join(home, ".local/state/pi-guard");
		fs.mkdirSync(path.join(state, "bin"), { recursive: true });
		fs.writeFileSync(path.join(state, "bin", "guard-door"), "orig");
		fs.writeFileSync(path.join(home, ".zshrc"), "orig");
		const f = mkPlace(3);
		const sh = (cmd: string) => Bun.spawnSync(["/usr/bin/sandbox-exec", "-f", f.profile, "/bin/sh", "-c", cmd], { stdout: "pipe", stderr: "pipe" }).exitCode;
		expect(sh(`printf x > '${path.join(state, "bin", "guard-door")}'`)).not.toBe(0);
		expect(sh(`printf x > '${path.join(state, "new")}'`)).not.toBe(0);
		expect(sh(`rm -f '${path.join(state, "bin", "guard-door")}'`)).not.toBe(0);
		expect(sh(`mv '${state}' '${state}.x'`)).not.toBe(0);
		expect(sh(`mv '${path.join(home, ".local")}' '${path.join(home, ".local.x")}'`)).not.toBe(0);
		expect(sh(`printf x >> '${path.join(home, ".zshrc")}'`)).not.toBe(0);
		expect(fs.readFileSync(path.join(state, "bin", "guard-door"), "utf8")).toBe("orig");
		expect(fs.readFileSync(path.join(home, ".zshrc"), "utf8")).toBe("orig");
		expect(sh(`printf x > '${path.join(home, "ok.txt")}'`)).toBe(0);
	});
	test("6: under it /bin/ps (setuid) fails, a nested sandbox-exec exits 71, the session and own controls and other markers cannot be written, the own marker can, elsewhere can, and the own marker cannot be removed", () => {
		const f = mkPlace(1);
		const sx = (args: string[]) => Bun.spawnSync(["/usr/bin/sandbox-exec", "-f", f.profile, ...args], { stdout: "pipe", stderr: "pipe" });
		const ps = sx(["/bin/ps", "-p", "1"]);
		expect(ps.exitCode).not.toBe(0);
		const nested = sx(["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true"]);
		expect(nested.exitCode).toBe(71);
		expect(nested.stderr.toString()).toContain("sandbox_apply");
		const sh = (cmd: string) => sx(["/bin/sh", "-c", cmd]).exitCode;
		expect(sh(`printf x >> '${sessionControl}'`)).not.toBe(0);
		expect(sh(`printf x >> '${f.control}'`)).not.toBe(0);
		expect(sh(`rm -f '${sessionControl}'`)).not.toBe(0);
		expect(fs.existsSync(sessionControl)).toBe(true);
		expect(sh(`printf x >> '${f.marker}'`)).toBe(0);
		expect(sh(`rm -f '${f.marker}'`)).not.toBe(0);
		expect(sh(`mv '${f.dir}' '${f.dir}.x'`)).not.toBe(0);
		expect(sh(`printf x > '${path.join(binDir, "elsewhere")}'`)).toBe(0);
		expect(fs.existsSync(f.marker)).toBe(true);
	});
	test("7: scan separation: a door job and a session-box daemon; each scan flags only its own; two door jobs with their own controls are told apart", async () => {
		expect(bin).not.toBe("");
		const run = jobRunOf(bin);
		const d1 = mkPlace(2);
		const d2 = mkPlace(3);
		// The session box, as markerRules writes it: deny the marker root, file-write-data on the session marker.
		const boxProfile = path.join(top, "box.sb");
		fs.writeFileSync(boxProfile, `(version 1)\n(allow default)\n(deny file-write* (subpath "${markerRoot}"))\n(allow file-write-data (literal "${sessionMarker}"))\n`);
		const pidFile = path.join(top, "pids");
		for (const p of [d1.profile, d2.profile, boxProfile]) Bun.spawnSync(["/usr/bin/sandbox-exec", "-f", p, forker, "30", pidFile], { stdin: "ignore", stdout: "ignore", stderr: "ignore" });
		const until = Date.now() + 3000;
		while ((fs.existsSync(pidFile) ? fs.readFileSync(pidFile, "utf8").trim().split("\n").length : 0) < 3 && Date.now() < until) await Bun.sleep(25);
		for (const l of fs.readFileSync(pidFile, "utf8").trim().split("\n")) pids.add(Number(l));
		const one = async (control: string, marker: string) => (await scanJobs(run, control, [marker])).get(marker)?.map((p) => p.pid) ?? [];
		const s = await one(sessionControl, sessionMarker);
		const a = await one(d1.control, d1.marker);
		const b = await one(d2.control, d2.marker);
		expect([s.length, a.length, b.length]).toEqual([1, 1, 1]);
		expect(new Set([...s, ...a, ...b]).size).toBe(3);
		// A door job's marker scanned with another door job's control flags nothing of the other's.
		expect(await stopJobs(run, d1.control, [d1.marker], 500)).toEqual([]);
		expect(await one(d2.control, d2.marker)).toEqual(b);
		expect(await one(sessionControl, sessionMarker)).toEqual(s);
	}, 20_000);
});

describe.if(!!compiler)("door jobs at the door server (Task 11: card every time, V40 re-check, own places, exempt from the call-end kill)", () => {
	const h3 = fs.realpathSync(fs.mkdtempSync(path.join(top, "srv-")));
	const places = doorPlaces({ home: h3 }, "door-job-server");
	const markerRoot = path.dirname(places.markers);
	let bin = "";
	beforeAll(async () => {
		fs.mkdirSync(places.markers, { recursive: true });
		fs.mkdirSync(path.dirname(places.socket), { recursive: true });
		fs.writeFileSync(places.control, "", { mode: 0o600 });
		const built = await buildDoor(places);
		if (built.ok) bin = built.path;
	}, 60_000);
	function relay() {
		const stdin = new PassThrough();
		const stdout = new PassThrough();
		const written: string[] = [];
		stdin.setEncoding("utf8");
		stdin.on("data", (d: string) => written.push(...d.split("\n").filter(Boolean)));
		const proc: RelayProc = { stdin, stdout, kill: () => {}, once: () => {} };
		const b64 = (s: string) => Buffer.from(s).toString("base64");
		return {
			proc,
			written,
			ready: () => stdout.write('{"ready":true}\n'),
			request: (id: number, argv: string[], run = RUN) => stdout.write(`${JSON.stringify({ id, run, pid: 1, cwd: b64(root), job: true, argv: argv.map(b64) })}\n`),
			exit: (id: number) => written.find((l) => l.startsWith(`${id} x `)),
			text: (id: number) => written.filter((l) => l.startsWith(`${id} o `) || l.startsWith(`${id} e `)).map((l) => Buffer.from(l.split(" ")[2] ?? "", "base64").toString()).join(""),
		};
	}
	const until = async (f: () => unknown, ms = 3000) => {
		for (const end = Date.now() + ms; !f() && Date.now() < end; ) await Bun.sleep(10);
	};
	let n = 0;
	async function serve(o: { ask?: DoorAnswer | ((card: DoorCard) => DoorAnswer | Promise<DoorAnswer>); refused?: Set<string>; ready?: boolean; hasUI?: boolean; sandboxExec?: string } = {}) {
		const r = relay();
		const asked: DoorCard[] = [];
		const started: { id: string; pid: number; marker: string; control: string; log: string; runId: string }[] = [];
		const failed: { id: string; why: string }[] = [];
		const answered: [string, DoorAnswer][] = [];
		const refused = o.refused ?? new Set<string>();
		const server = new DoorServer({
			binary: bin,
			places,
			spawnRelay: () => r.proc,
			penv: { PATH: "/usr/bin:/bin", HOME: home },
			...(o.sandboxExec ? { sandboxExec: o.sandboxExec } : {}),
			hooks: {
				ctx: () => ctxOf({ refused }),
				ask: async (card) => {
					asked.push(card);
					return typeof o.ask === "function" ? o.ask(card) : (o.ask ?? "once");
				},
				answered: (card, a) => {
					answered.push([card.key, a]);
					if (a === "no") refused.add(card.key);
				},
				live: () => ({ hasUI: o.hasUI ?? true, marked: false }),
			},
			jobs: {
				ready: () => o.ready ?? true,
				place: () => {
					n++;
					return { id: `d${n}`, dir: doorJobDir(places, n), markerRoot, log: path.join(h3, "j", `d${n}.log`) };
				},
				started: (req, j) => (started.push({ id: j.id, pid: j.pid, marker: j.marker, control: j.control, log: j.log, runId: req.run }), true),
				failed: (id, why) => void failed.push({ id, why }),
			},
		});
		const s = server.start();
		r.ready();
		expect(await s).toBe(true);
		return { r, server, asked, started, failed, answered, refused };
	}
	const grandchild = async (marker: string, control: string) => {
		let found: number[] = [];
		await until(async () => false, 0);
		for (const end = Date.now() + 3000; Date.now() < end; ) {
			found = (await scanJobs(jobRunOf(bin), control, [marker])).get(marker)?.map((p) => p.pid) ?? [];
			if (found.length) break;
			await Bun.sleep(50);
		}
		for (const p of found) pids.add(p);
		return found;
	};

	test("2: a door-job card shows the exact argv and offers Once only; Once starts it under its own profile, recorded as d1 before the client hears 'started'; the call's end does not stop it (4)", async () => {
		const { r, server, asked, started } = await serve();
		r.request(1, [forker, "30"]);
		await until(() => r.exit(1));
		expect(r.exit(1)).toBe("1 x 0");
		expect(asked.map((c) => [c.door, c.argv, c.program])).toEqual([["door-job", [forker, "30"], forker]]);
		expect(started.map((s) => [s.id, s.runId])).toEqual([["d1", RUN]]);
		expect(r.text(1)).toContain(`pi-guard: door job d1 started (pid ${started[0].pid}); output: ${started[0].log}. /guard jobs lists it; it stops when the session ends.`);
		expect(fs.readFileSync(path.join(path.dirname(started[0].marker), "profile.sb"), "utf8")).toBe(doorJobProfile(markerRoot, started[0].marker, "d1", neverWrittenPaths(env)));
		const live = await grandchild(started[0].marker, started[0].control);
		expect(live.length).toBe(1);
		// The call ends: its door calls are aborted, the door job is not.
		server.abortRun(RUN);
		await Bun.sleep(200);
		expect(await grandchild(started[0].marker, started[0].control)).toEqual(live);
		// The session scan never flags it.
		fs.mkdirSync(path.dirname(jobMarkerOf(places)), { recursive: true });
		if (!fs.existsSync(jobMarkerOf(places))) fs.writeFileSync(jobMarkerOf(places), "", { mode: 0o400 });
		expect((await scanJobs(jobRunOf(bin), places.control, [jobMarkerOf(places)])).get(jobMarkerOf(places))).toEqual([]);
		expect(await stopJobs(jobRunOf(bin), started[0].control, [started[0].marker], 500)).toEqual([]);
		server.stop();
	}, 20_000);
	test("2, V33: No refuses it, and the same call is refused for the session with no card; a card timeout is waiting (75), nothing started", async () => {
		const { r, server, asked, started } = await serve({ ask: "no" });
		r.request(1, [forker, "30"]);
		await until(() => r.exit(1));
		expect(r.exit(1)).toBe("1 x 126");
		expect(r.text(1)).toContain("as a door job");
		r.request(2, [forker, "30"]);
		await until(() => r.exit(2));
		expect([r.exit(2), asked.length, started.length]).toEqual(["2 x 126", 1, 0]);
		expect(r.text(2)).toContain("not asked again");
		server.stop();
		const w = await serve({ ask: "waiting" });
		w.r.request(1, [forker, "31"]);
		await until(() => w.r.exit(1));
		expect([w.r.exit(1), w.started.length]).toEqual(["1 x 75", 0]);
		w.server.stop();
	});
	test("3 (V40): the program replaced while the card is open, the program gaining setuid, or a path argument swapped for a link: refused, nothing starts", async () => {
		const prog = path.join(binDir, "forker-copy");
		fs.copyFileSync(forker, prog);
		fs.chmodSync(prog, 0o755);
		const a = await serve({
			ask: () => {
				fs.rmSync(prog);
				fs.copyFileSync(selfbox, prog);
				fs.chmodSync(prog, 0o755);
				return "once";
			},
		});
		a.r.request(1, [prog, "30"]);
		await until(() => a.r.exit(1));
		expect([a.r.exit(1), a.started.length]).toEqual(["1 x 126", 0]);
		expect(a.r.text(1)).toContain("the program changed while the card was open");
		a.server.stop();
		const b = await serve({ ask: () => (fs.chmodSync(prog, 0o4755), "once") });
		b.r.request(1, [prog, "30"]);
		await until(() => b.r.exit(1));
		expect([b.r.exit(1), b.started.length]).toEqual(["1 x 126", 0]);
		b.server.stop();
		const arg = path.join(binDir, "argfile");
		fs.writeFileSync(arg, "x");
		const c = await serve({
			ask: () => {
				fs.rmSync(arg);
				fs.symlinkSync(path.join(home, ".pi", "agent", "pi-guard.json"), arg);
				return "once";
			},
		});
		c.r.request(1, [forker, "30", arg]);
		await until(() => c.r.exit(1));
		expect([c.r.exit(1), c.started.length]).toEqual(["1 x 126", 0]);
		c.server.stop();
	});
	test("5: a door job asked by a run that is not in flight (a job whose call ended) is refused, naming /guard jobs; jobs off and no person are refused with no card", async () => {
		const { r, server, asked } = await serve();
		r.request(1, [forker, "30"], "toolu_gone-0000");
		await until(() => r.exit(1));
		expect(r.exit(1)).toBe("1 x 126");
		expect(r.text(1)).toContain("/guard jobs");
		server.stop();
		for (const o of [{ ready: false }, { hasUI: false }]) {
			const x = await serve(o);
			x.r.request(1, [forker, "30"]);
			await until(() => x.r.exit(1));
			expect([x.r.exit(1), x.asked.length, x.started.length]).toEqual(["1 x 126", 0, 0]);
			x.server.stop();
		}
		expect(asked.length).toBe(0);
	});
	test("6: a program that sandboxes itself exits 71 under the allow-all profile: the job is reported failed with the reason; a spawn error answers with a refusal and records nothing", async () => {
		const { r, server, started, failed } = await serve();
		r.request(1, [selfbox]);
		await until(() => r.exit(1));
		expect(r.exit(1)).toBe("1 x 0");
		await until(() => failed.length, 3000);
		expect(failed).toEqual([{ id: started[0].id, why: "pi-guard: selfbox cannot run under the allow-all profile (it puts itself in a sandbox); refused as a job" }]);
		server.stop();
		const x = await serve({ sandboxExec: path.join(binDir, "no-such-sandbox-exec") });
		x.r.request(1, [forker, "30"]);
		await until(() => x.r.exit(1));
		expect([x.r.exit(1), x.started.length]).toEqual(["1 x 126", 0]);
		expect(x.r.text(1)).toContain("could not start");
		x.server.stop();
	});
	test("Gemini #7, #12: a plain-door refusal is refused before the program is read (no hash, no codesign); a run not in flight gets the V38 line naming /guard jobs even when the session hook has no such run", async () => {
		let reads = 0;
		const r = relay();
		const server = new DoorServer({
			binary: bin,
			places,
			spawnRelay: () => r.proc,
			penv: { PATH: "/usr/bin:/bin", HOME: home },
			programFacts: async (real) => (reads++, programFacts(real)),
			hooks: { ctx: () => ctxOf(), ask: async () => "once", live: (req) => (req.run === RUN ? { hasUI: true, marked: false } : undefined) },
			jobs: { ready: () => true, place: () => undefined, started: () => true, failed: () => {} },
		});
		const s = server.start();
		r.ready();
		expect(await s).toBe(true);
		r.request(1, ["bash", "-c", "echo hi"]);
		await until(() => r.exit(1));
		expect([r.exit(1), reads]).toEqual(["1 x 126", 0]);
		r.request(2, [forker, "30"], "toolu_gone-0000");
		await until(() => r.exit(2));
		expect(r.exit(2)).toBe("2 x 126");
		expect(r.text(2)).toContain("/guard jobs");
		server.stop();
	});
	test("Gemini #8: the state read after the program's facts (not before) decides: a person gone while the program is read again refuses", async () => {
		let reads = 0;
		let ui = true;
		const r = relay();
		const server = new DoorServer({
			binary: bin,
			places,
			spawnRelay: () => r.proc,
			penv: { PATH: "/usr/bin:/bin", HOME: home },
			programFacts: async (real) => {
				reads++;
				const f = await programFacts(real);
				if (reads === 2) ui = false;
				return f;
			},
			hooks: { ctx: () => ctxOf(), ask: async () => "once", live: () => ({ hasUI: ui, marked: false }) },
			jobs: { ready: () => true, place: () => ({ id: "d9", dir: doorJobDir(places, 9), markerRoot, log: path.join(h3, "j", "d9.log") }), started: () => true, failed: () => {} },
		});
		const s = server.start();
		r.ready();
		expect(await s).toBe(true);
		r.request(1, [forker, "30"]);
		await until(() => r.exit(1));
		expect([r.exit(1), reads, fs.existsSync(doorJobDir(places, 9))]).toEqual(["1 x 126", 2, false]);
		server.stop();
	});
	test("Gemini #3: a session that ended while the door job started (started says no): the child is stopped, its folder removed, the call refused", async () => {
		let pid = 0;
		const r = relay();
		const server = new DoorServer({
			binary: bin,
			places,
			spawnRelay: () => r.proc,
			penv: { PATH: "/usr/bin:/bin", HOME: home },
			hooks: { ctx: () => ctxOf(), ask: async () => "once", live: () => ({ hasUI: true, marked: false }) },
			jobs: { ready: () => true, place: () => ({ id: "d8", dir: doorJobDir(places, 8), markerRoot, log: path.join(h3, "j", "d8.log") }), started: (_req, j) => ((pid = j.pid), false), failed: () => {} },
		});
		const s = server.start();
		r.ready();
		expect(await s).toBe(true);
		r.request(1, [forker, "30"]);
		await until(() => r.exit(1));
		expect(r.exit(1)).toBe("1 x 126");
		expect(r.text(1)).toContain("the session ended while it started");
		expect(fs.existsSync(doorJobDir(places, 8))).toBe(false);
		await Bun.sleep(200);
		let alive = true;
		try {
			process.kill(pid, 0);
		} catch {
			alive = false;
		}
		expect(alive).toBe(false);
		server.stop();
	});
	test("Gemini #3 (advisor follow-up): a door job whose children already left its process group when started says no: they are stopped by its own marker before its folder goes", async () => {
		const r = relay();
		const server = new DoorServer({
			binary: bin,
			places,
			spawnRelay: () => r.proc,
			penv: { PATH: "/usr/bin:/bin", HOME: home },
			hooks: { ctx: () => ctxOf(), ask: async () => "once", live: () => ({ hasUI: true, marked: false }) },
			jobs: {
				ready: () => true,
				place: () => ({ id: "d7", dir: doorJobDir(places, 7), markerRoot, log: path.join(h3, "j", "d7.log") }),
				started: () => {
					// A busy session: forker double-forks and calls setsid before the answer comes.
					const until = Date.now() + 300;
					while (Date.now() < until) {}
					return false;
				},
				failed: () => {},
			},
		});
		const s = server.start();
		r.ready();
		expect(await s).toBe(true);
		r.request(1, [forker, "37"]);
		await until(() => r.exit(1), 5000);
		expect(r.exit(1)).toBe("1 x 126");
		expect(r.text(1)).toContain("the session ended while it started");
		await Bun.sleep(300);
		const left = Bun.spawnSync(["/usr/bin/pgrep", "-f", `${forker} 37`]).stdout.toString().trim().split("\n").filter(Boolean).map(Number);
		for (const p of left) pids.add(p);
		expect(left).toEqual([]);
		expect(fs.existsSync(doorJobDir(places, 7))).toBe(false);
		server.stop();
	}, 20_000);
	test("review G1 F6.6: the exit-71 log read takes a regular file only, at most 64 KiB", () => {
		const f = path.join(binDir, "big.log");
		fs.writeFileSync(f, `${"x".repeat(70 << 10)}sandbox_apply`);
		expect(readJobLog(f)?.length).toBe(64 << 10);
		fs.symlinkSync("/dev/zero", path.join(binDir, "zero.log"));
		expect(readJobLog(path.join(binDir, "zero.log"))).toBeUndefined();
		fs.writeFileSync(path.join(binDir, "ok.log"), "sandbox-exec: sandbox_apply: Operation not permitted\n");
		expect(readJobLog(path.join(binDir, "ok.log"))).toContain("sandbox_apply");
	});
});

describe("the job record with a door job (review G1 F6.6, H2, H3)", () => {
	test("a door job is trusted only with its derived own control and marker (<start>/.dj-N) and no walk; a crossed control, a box walk or a wrong N is no record", async () => {
		const { checkJobRecord, doorJobPathsOk } = await import("../src/box/jobs.ts");
		const { session8 } = await import("../src/door/places.ts");
		const places = doorPlaces({ home: path.join(top, "h4") }, "rec-session", "0000abcd");
		const name = path.basename(places.shims);
		const boxDir = path.join(top, "boxdir");
		const f = doorJobFiles(doorJobDir(places, 2));
		const dj = { id: "d2", kind: "door" as const, runId: "toolu_x-1", command: "x", startedAt: "t", marker: f.marker, control: f.control, procs: [], walkFile: "" };
		expect(doorJobPathsOk(dj)).toBe(true);
		const rec = (jobs: unknown[]) => ({ session: "rec-session", name, owner: { pid: 1, start: "1.000001" }, markers: places.markers, control: places.control, sessionMarkers: [jobMarkerOf(places)], jobs, at: "t" });
		expect(session8("rec-session")).toBe(name.slice(0, 8));
		expect(checkJobRecord(rec([dj]), name, places, boxDir)).toBeDefined();
		for (const bad of [{ control: places.control }, { walkFile: path.join(boxDir, "toolu_x-1.walk") }, { id: "d3" }, { marker: path.join(places.markers, ".dj-2", "other") }, { kind: "box" }])
			expect([bad, checkJobRecord(rec([{ ...dj, ...bad }]), name, places, boxDir)]).toEqual([bad, undefined]);
	});
});

describe.if(!!compiler)("Gemini review of P3.2 (door job): fixes", () => {
	test("#4: the profile also denies writes to each folder above the marker root: renaming or removing one fails, files inside them can still be made", () => {
		const h5 = fs.realpathSync(fs.mkdtempSync(path.join(top, "anc-")));
		const places = doorPlaces({ home: h5 }, "door-job-anc");
		const markerRoot = path.dirname(places.markers);
		const f = doorJobFiles(doorJobDir(places, 1));
		fs.mkdirSync(f.dir, { recursive: true });
		fs.writeFileSync(f.marker, "", { mode: 0o400 });
		fs.writeFileSync(f.control, "");
		fs.writeFileSync(f.profile, doorJobProfile(markerRoot, f.marker, "d1", neverWrittenPaths({ ...env, home: h5 })));
		const sh = (cmd: string) => Bun.spawnSync(["/usr/bin/sandbox-exec", "-f", f.profile, "/bin/sh", "-c", cmd], { stdout: "pipe", stderr: "pipe" }).exitCode;
		const state = path.dirname(markerRoot);
		expect(sh(`mv '${state}' '${state}.bak'`)).not.toBe(0);
		expect(sh(`mv '${path.dirname(state)}' '${path.dirname(state)}.bak'`)).not.toBe(0);
		expect(sh(`mv '${h5}' '${h5}.bak'`)).not.toBe(0);
		expect(fs.existsSync(f.marker)).toBe(true);
		expect(sh(`printf x > '${path.join(state, "other-file")}'`)).toBe(0);
		expect(sh(`printf x > '${path.join(h5, "x")}'`)).toBe(0);
	});
	test("#5: tart with an option before its verb is a tart run (the option may take a value); tart alone, --version and the read verbs are not", () => {
		expect(tartRunOf(["tart", "--dir", "list", "run", "mac_jr"], undefined)).toBe(true);
		expect(tartRunOf(["tart", "-x", "ip"], undefined)).toBe(true);
		expect(tartRunOf(["tart"], undefined)).toBe(false);
		expect(tartRunOf(["tart", "--version"], undefined)).toBe(false);
		expect(tartRunOf(["tart", "LIST"], undefined)).toBe(false);
		expect(tartRunOf(["tart", "ip", "mac_jr"], undefined)).toBe(false);
	});
	test("#13: the exit-71 log read never blocks on a FIFO and reads a regular file only", () => {
		const fifo = path.join(binDir, "fifo.log");
		Bun.spawnSync(["/usr/bin/mkfifo", fifo]);
		const t = performance.now();
		expect(readJobLog(fifo)).toBeUndefined();
		expect(performance.now() - t).toBeLessThan(1000);
	});
});

describe("Gemini review of P3.2 (jobs): fixes", () => {
	test("#1: a door job not yet confirmed whose first process has not exited stays listed through an empty scan (it may not be in its sandbox yet); once it exited, an empty scan ends it", async () => {
		const { checkJobs } = await import("../src/box/run.ts");
		const { JobTable } = await import("../src/box/jobs.ts");
		const places = doorPlaces({ home: path.join(top, "h6") }, "door-job-start", "0000aaaa");
		const f = doorJobFiles(doorJobDir(places, 1));
		fs.mkdirSync(f.dir, { recursive: true });
		for (const p of [f.marker, f.control]) fs.writeFileSync(p, "");
		const table = new JobTable();
		table.add({ kind: "door", runId: "toolu_x-1", command: "x", startedAt: "t", marker: f.marker, control: f.control, procs: [], walkFile: "", unconfirmed: true }, "d1");
		const deps = { state: { jobs: table, unchecked: new Set<string>() }, jobRun: async () => ({ code: 0, stdout: "" }), boxDir: path.join(top, "bd6") } as never;
		let leader = true;
		const a = await checkJobs(deps, { starting: () => leader });
		expect([a.ended.length, table.count()]).toEqual([0, 1]);
		leader = false;
		const b = await checkJobs(deps, { starting: () => leader });
		expect([b.ended.map((j) => j.id), table.count(), fs.existsSync(f.dir)]).toEqual([["d1"], 0, false]);
	});
	test("#6: a stop or scan that fails for one control group still runs for every other group, then fails", async () => {
		const { stopGroups, scanGroups } = await import("../src/box/jobs.ts");
		const seen: string[] = [];
		const run = async (args: string[]) => {
			seen.push(args[0] === "--stop" ? args[2] : args[1]);
			return { code: (args[0] === "--stop" ? args[2] : args[1]) === "c1" ? 2 : 0, stdout: "" };
		};
		const groups = [{ control: "c1", markers: ["m1"] }, { control: "c2", markers: ["m2"] }];
		await expect(stopGroups(run, groups, 10)).rejects.toThrow();
		expect(seen).toEqual(["c1", "c2"]);
		seen.length = 0;
		await expect(scanGroups(run, groups)).rejects.toThrow();
		expect(seen).toEqual(["c1", "c2"]);
	});
	test("#9: a job's window: paths written in it join its exact allows for the check only; its own exact allows stay after", async () => {
		const { jobWindowAllow } = await import("../src/box/run.ts");
		const w = jobWindowAllow(["/r/Makefile"], ["/r/Makefile", "/r/b"]);
		expect(w.during.sort()).toEqual(["/r/Makefile", "/r/b"]);
		expect(w.after).toEqual(["/r/Makefile"]);
	});
	test("#10, #14: a record adopted by itself, by another session, or with a box job named dN is no record; an adoption cycle adopts nothing", async () => {
		const { adopterOf, checkJobRecord } = await import("../src/box/jobs.ts");
		const places = doorPlaces({ home: path.join(top, "h7") }, "rec2", "0000abcd");
		const name = path.basename(places.shims);
		const base = { session: "rec2", name, owner: { pid: 1, start: "1.000001" }, markers: places.markers, control: places.control, sessionMarkers: [jobMarkerOf(places)], jobs: [], at: "t" };
		expect(checkJobRecord(base, name, places, path.join(top, "bd7"))).toBeDefined();
		expect(checkJobRecord({ ...base, adoptedBy: name }, name, places, path.join(top, "bd7"))).toBeUndefined();
		expect(checkJobRecord({ ...base, adoptedBy: "ffffffff-00000001" }, name, places, path.join(top, "bd7"))).toBeUndefined();
		const boxAsD = { id: "d1", kind: "box", runId: "toolu_x-1", command: "x", startedAt: "t", marker: path.join(places.markers, "toolu_x-1", "probe"), control: places.control, procs: [], walkFile: path.join(top, "bd7", "toolu_x-1.walk") };
		expect(checkJobRecord({ ...base, jobs: [boxAsD] }, name, places, path.join(top, "bd7"))).toBeUndefined();
		expect(checkJobRecord({ ...base, jobs: [{ ...boxAsD, id: "j1" }] }, name, places, path.join(top, "bd7"))).toBeDefined();
		// A <-> B: each names the other's session marker, but neither chain reaches a live start: no adopter.
		const rec = (n: string, by: string | undefined, markers: string[]) => ({ name: n, adoptedBy: by, sessionMarkers: markers }) as never;
		const recs = new Map([["aaaaaaaa-00000001", rec("aaaaaaaa-00000001", "aaaaaaaa-00000002", ["mA", "mB"])], ["aaaaaaaa-00000002", rec("aaaaaaaa-00000002", "aaaaaaaa-00000001", ["mA", "mB"])], ["aaaaaaaa-00000003", rec("aaaaaaaa-00000003", undefined, ["mC", "mD"])], ["aaaaaaaa-00000004", rec("aaaaaaaa-00000004", "aaaaaaaa-00000003", ["mD"])]]);
		const markerOfName = (n: string) => ({ "aaaaaaaa-00000001": "mA", "aaaaaaaa-00000002": "mB", "aaaaaaaa-00000003": "mC", "aaaaaaaa-00000004": "mD" })[n];
		expect(adopterOf("aaaaaaaa-00000001", recs, markerOfName)).toBeUndefined();
		expect(adopterOf("aaaaaaaa-00000002", recs, markerOfName)).toBeUndefined();
		expect(adopterOf("aaaaaaaa-00000004", recs, markerOfName)).toBe("aaaaaaaa-00000003");
	});
});
