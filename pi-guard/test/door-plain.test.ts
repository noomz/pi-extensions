/** T23 P2.3 Task 15: plain doors (SPEC-boundary I.door, V19, V23, V25 give-up 7, V27, V33, V38; SPEC-decidable I.budget; review F7, F9, F14c). */
import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { BUDGET_ARGS, BUDGET_BYTES, BUDGET_COMMANDS } from "../src/budget.ts";
import { crossingKey, KEEP } from "../src/boundary.ts";
import { builtinVerdict, type BuiltinCtx } from "../src/door/builtin.ts";
import { doorEnv } from "../src/door/env.ts";
import { doorPlaces } from "../src/door/places.ts";
import { herdrOwnPane } from "../src/door/plain.ts";
import { type DoorAnswer, DoorServer, type RelayProc, runProgram } from "../src/door/server.ts";
import { type DoorCall, type DoorCtx, doorFacts, doorVerdict } from "../src/door/verdict.ts";
import type { Env } from "../src/effects.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { doorCardModel } from "../src/ui.ts";

const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "door-plain-")));
afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
const home = path.join(top, "home");
const root = path.join(home, "proj");
fs.mkdirSync(path.join(root, "node_modules", ".bin"), { recursive: true });
fs.writeFileSync(path.join(root, "node_modules", ".bin", "vite"), "#!/bin/sh\n", { mode: 0o755 });
const env: Env = { root, home, cdpath: false, scratch: ["/private/tmp"] };
const PANE = "wC:pJ2";
const HOST: Record<string, string> = { herdr: "/opt/homebrew/bin/herdr", ls: "/bin/ls", bash: "/bin/bash", env: "/usr/bin/env", npm: "/opt/homebrew/bin/npm", make: "/usr/bin/make", python3: "/usr/bin/python3", awk: "/usr/bin/awk", sqlite3: "/usr/bin/sqlite3", arch: "/usr/bin/arch", security: "/usr/bin/security", pkill: "/usr/bin/pkill", vim: "/usr/bin/vim", brew: "/opt/homebrew/bin/brew", tart: "/opt/homebrew/bin/tart" };
const RUN = "toolu_p-0000aaaa";
const ctxOf = (o: Partial<DoorCtx> = {}): DoorCtx => ({
	env,
	boundary: { folders: [{ path: root, undo: true, from: "start" }] },
	rules: [],
	marked: false,
	answers: new Map(),
	refused: new Set(),
	inflight: new Set([RUN]),
	// node_modules/.bin is in the session's folder: the host lookup drops it, so vite is not found.
	resolve: (p) => (path.isAbsolute(p) ? (fs.existsSync(p) ? fs.realpathSync(p) : undefined) : HOST[p]),
	exists: (p) => fs.existsSync(p),
	ownPane: PANE,
	...o,
});
const call = (argv: string[]): DoorCall => ({ run: RUN, pid: 1, cwd: root, argv });
const v = (argv: string[], o: Partial<DoorCtx> = {}) => doorVerdict(call(argv), ctxOf(o));
const why = (argv: string[], o: Partial<DoorCtx> = {}) => {
	const x = v(argv, o);
	return x.kind === "refuse" ? x.why : x.kind;
};

describe("the plain door verdict (I.door, give-up 7)", () => {
	test("1: herdr pane layout --pane <pi's pane> is a plain card showing the expanded argv, keyed by the exact call, every time", () => {
		const argv = ["herdr", "pane", "layout", "--pane", PANE];
		const x = v(argv);
		const key = crossingKey({ kind: "door", program: HOST.herdr, args: argv.slice(1) });
		expect(x).toEqual({ kind: "card", door: "plain", key, program: HOST.herdr, argv });
		expect(KEEP.door.card).toBe("once");
		// No answer covers a plain call: an earlier answer under its key still gives a card (once, I.keep).
		expect(v(argv, { answers: new Map([[key, "session"]]) }).kind).toBe("card");
		expect(v(argv, { answers: new Map([[key, "once"]]) }).kind).toBe("card");
		// The plain fact, not a missing answer, makes it a card (Decide.PlainOnceOnly).
		expect(doorFacts(call(argv), ctxOf({ answers: new Map([[key, "session"]]) })).facts).toMatchObject({ plain: true, answered: true });
	});
	test("2: herdr read, screen and act calls all ask at the door", () => {
		for (const a of [["pane", "list"], ["pane", "read", "p1"], ["pane", "run", "p1", "ls"]]) expect([a.join(" "), why(["herdr", ...a])]).toEqual([a.join(" "), "card"]);
	});
	test("3 (review F9): herdr calls that type into or close pi's own pane are refused with no card, in every spelling", () => {
		const refused = [
			["pane", "send-text", PANE, "hi"],
			["pane", "send-keys", PANE, "Enter"],
			["pane", "run", PANE, "ls"],
			["pane", "close", PANE],
			["pane", "send-text", `--pane=${PANE}`, "hi"],
			["pane", "send-text", "-p", PANE, "hi"],
			["pane", "send-text", `-p${PANE}`, "hi"],
			["pane", "send-text", " " + PANE + " ", "hi"],
			["pane", "send-text", "--current", "hi"],
			["pane", "run", "p9", "ls", "--current"],
			["pane", "send-text"],
			["pane", "send-text", "", "hi"],
			["pane", "send-text", "  ", "hi"],
			["pane", "send-keys", "--literal", "x"],
			["--machine", "oma", "pane", "send-text"],
			["agent", "prompt", "a1", "hi"],
			["agent", "send-keys", "a1", "Enter"],
			["agent", "start", "x", "--kind", "pi", "--pane", "p1"],
			["agent", "rename", "a1", "b"],
			["agent", "focus", "a1"],
			["agent", "attach", "a1"],
		];
		for (const a of refused) {
			const w = why(["herdr", ...a]);
			expect([a.join(" "), w.startsWith("pi-guard: herdr")]).toEqual([a.join(" "), true]);
			expect(doorFacts(call(["herdr", ...a]), ctxOf()).facts.ownPane).toBe(true);
		}
		// Another pane, and reads of pi's own pane, keep their card.
		for (const a of [["pane", "send-text", "p9", "hi"], ["pane", "run", "w1:p3", "ls"], ["pane", "layout", "--pane", PANE], ["pane", "read", PANE], ["agent", "list"], ["agent", "read", "a1"]])
			expect([a.join(" "), why(["herdr", ...a])]).toEqual([a.join(" "), "card"]);
		// Not in herdr: no pane of pi's to match, but a missing target or --current still refuses.
		expect(why(["herdr", "pane", "send-text", "p9", "hi"], { ownPane: undefined })).toBe("card");
		expect(why(["herdr", "pane", "send-text", "--current", "hi"], { ownPane: undefined })).toContain("--current");
		expect(herdrOwnPane(["pane", "send-text", PANE, "hi"], PANE)).toContain("pi's own pane");
	});
	test("3 (D8, review F9): the herdr door's env has its socket and no pane, tab or workspace id", () => {
		const penv = { PATH: "/usr/bin", HOME: home, HERDR_PANE_ID: PANE, HERDR_TAB_ID: "t1", HERDR_WORKSPACE_ID: "w1", HERDR_SOCKET_PATH: "/tmp/h.sock", HERDR_ENV: "1", SSH_AUTH_SOCK: "/tmp/agent", SECRET_TOKEN: "x" };
		expect(doorEnv(penv, { herdr: true })).toEqual({ TERM: "dumb", PATH: "/usr/bin", HOME: home, HERDR_SOCKET_PATH: "/tmp/h.sock", HERDR_ENV: "1" });
		expect(doorEnv(penv)).toEqual({ TERM: "dumb", PATH: "/usr/bin", HOME: home });
	});
	test("4 (I.budget): over budget or a character the card cannot show: refused, no card, the limit named", () => {
		expect(why(["herdr", "pane", "send-text", "p9", "x".repeat(BUDGET_BYTES)])).toContain(String(BUDGET_BYTES));
		expect(why(["ls", ...Array.from({ length: BUDGET_ARGS }, () => "-l")])).toContain(String(BUDGET_ARGS));
		expect(why(["herdr", "pane", "send-text", "p9", `a${String.fromCodePoint(0x202e)}b`])).toContain("U+202E");
		expect(doorFacts(call(["herdr", "x".repeat(BUDGET_BYTES)]), ctxOf()).facts.overBudget).toBe(true);
	});
	test("5 (review F7): shells, interpreters, wrappers, build tools and box-written programs never reach a door", () => {
		const cases = [["bash", "-c", "x"], ["/usr/bin/env", "x"], ["npm", "publish"], ["make"], ["python3", "/x.py"], ["vite"], ["awk", "BEGIN{system(\"x\")}"], ["sqlite3"], ["arch", "-arm64", "/bin/sh"], ["security", "dump-keychain"], ["pkill", "pi"], ["vim"], ["brew", "install", "x"], [path.join(root, "node_modules", ".bin", "vite")]];
		for (const c of cases) expect([c.join(" "), v(c).kind]).toEqual([c.join(" "), "refuse"]);
	});
	test("review P2.3 #2 (I.never): an argument naming home, a folder above it or one holding a never-list entry is refused", () => {
		fs.mkdirSync(path.join(home, ".local", "state"), { recursive: true });
		for (const argv of [
			["tar", "-cf", path.join(root, "out.tar"), home],
			["tart", "list", "/"],
			["tart", path.join(home, ".local", "state")],
			["tart", path.join(home, ".local")],
			["tart", `--dir=${home}`],
			["tart", "~"],
		]) {
			const x = v(argv, { resolve: (p) => (p === "tar" ? "/usr/bin/tar" : HOST[p]) });
			expect([argv.join(" "), x.kind]).toEqual([argv.join(" "), "refuse"]);
		}
		// A file in the session's folder still asks.
		expect(why(["tart", path.join(root, "note.txt")])).toBe("card");
	});
	test("review P2.3 #11: paths split on , and ; and percent-encoded file:// URLs are read as the host would", () => {
		const ssh = path.join(home, ".ssh", "id_ed25519");
		for (const argv of [
			["tart", `--files=/tmp/ok,${ssh}`],
			["tart", `--files=${home}/.zshrc;/tmp/ok`],
			["tart", `${root}/a,${ssh}`],
			["tart", `file://${root}/link/%2e%2e/.zshrc`],
			["tart", `file://${root}/link/%2E%2E/x`],
			["tart", `file://${home}/.ssh%2fid_ed25519`],
			["tart", "file:///%zz"],
		]) expect([argv.join(" "), v(argv).kind]).toEqual([argv.join(" "), "refuse"]);
		expect(why(["tart", "--files=/tmp/a,/tmp/b"])).toBe("card");
		expect(why(["tart", "-o", "pid=,comm="])).toBe("card");
		expect(why(["tart", `file://${root}/a%20b.txt`])).toBe("card");
	});
	test("review P2.3 #9: a folder linked into one the box can write counts as box-writable (hostPath drops it)", async () => {
		const { boxCanWrite } = await import("../src/door/verdict.ts");
		const { hostPath } = await import("../src/door/env.ts");
		fs.mkdirSync(path.join(root, "bin"), { recursive: true });
		const link = path.join(home, "bin-link");
		if (!fs.existsSync(link)) fs.symlinkSync(path.join(root, "bin"), link);
		const c = ctxOf();
		expect(boxCanWrite(link, c)).toBe(true);
		expect(boxCanWrite(path.join(link, "tool"), c)).toBe(true);
		expect(hostPath(`${link}:/usr/bin`, (d) => boxCanWrite(d, c))).toBe("/usr/bin");
		expect(boxCanWrite("/usr/bin", c)).toBe(false);
	});
	test("review P2.3 #4: versioned or aliased built-in door programs and sftp never reach a plain door", () => {
		const bins: Record<string, string> = { git2: "/usr/local/bin/git2", ssh2: "/usr/local/bin/ssh2", rsync3: "/usr/local/bin/rsync3", openrsync: "/usr/bin/openrsync", sftp: "/usr/bin/sftp", scp2: "/usr/local/bin/scp2", Git: "/usr/local/bin/Git", gt: "/usr/local/bin/git-2.47" };
		for (const p of Object.keys(bins)) expect([p, why([p, "x"], { resolve: (q) => bins[q] })]).toEqual([p, expect.stringContaining("has no plain door")]);
	});
	test("review P2.3 #3: herdr options before the group or between group and verb are read by an allowlist; anything else is refused", () => {
		for (const a of [
			["pane", "--machine", "local", "send-text", PANE, "hi"],
			["pane", "--json", "send-text", "p9", "hi"],
			["pane", "--", "send-text", PANE, "hi"],
			["agent", "--json", "prompt", "a1", "hi"],
			["--socket", "/tmp/herdr.sock", "pane", "send-text", PANE, "hi"],
			["--json", "pane", "list"],
			["--", "pane", "list"],
			["-x", "pane", "list"],
		]) expect([a.join(" "), why(["herdr", ...a])]).toEqual([a.join(" "), expect.stringMatching(/^pi-guard: herdr/)]);
		// Known prefix options keep the call's own rules.
		expect(why(["herdr", "--session", "s1", "pane", "list"])).toBe("card");
		expect(why(["herdr", "--machine=box", "pane", "list"])).toBe("card");
		expect(why(["herdr", "--remote", "r", "pane", "send-text", PANE, "x"])).toMatch(/own pane/);
		expect(why(["herdr", "pane", "--help"])).toBe("card");
	});
	test("review P2.3 #6: the card tells a real newline or tab from a typed backslash, and escapes invisible characters in the command", () => {
		const BS = String.fromCharCode(92);
		const NL = String.fromCharCode(10);
		const TAB = String.fromCharCode(9);
		const real = doorCardModel({ door: "plain", program: HOST.herdr, argv: ["herdr", "pane", "send-text", "p9", `hi${NL}rm -rf /tmp/x`, `a${TAB}b`, `c${BS}d`] }, "herdr x");
		const typed = doorCardModel({ door: "plain", program: HOST.herdr, argv: ["herdr", "pane", "send-text", "p9", `hi${BS}nrm -rf /tmp/x`, `a${BS}tb`, `c${BS}d`] }, "herdr x");
		expect(real.lines[1]).toBe(`  herdr pane send-text p9 $'hi${BS}nrm -rf /tmp/x' $'a${BS}tb' 'c${BS}d'`);
		expect(typed.lines[1]).toBe(`  herdr pane send-text p9 'hi${BS}nrm -rf /tmp/x' 'a${BS}tb' 'c${BS}d'`);
		// $'...' escapes its own backslash and quote.
		expect(doorCardModel({ door: "plain", program: "/bin/x", argv: ["x", `a${BS}b${NL}'`] }, "x").lines[1]).toBe(`  x $'a${BS}${BS}b${BS}n${BS}''`);
		const cmd = doorCardModel({ door: "plain", program: "/bin/x", argv: ["x"] }, `echo safe${String.fromCodePoint(0x202e)}txt${String.fromCodePoint(0x2028)}x${String.fromCodePoint(0xe0041)}`);
		expect(cmd.command.join("")).toBe(`echo safe${BS}u202etxt${BS}u2028x${BS}u{e0041}`);
	});
	test("review P2.3 #7 (SPEC-boundary §C): an argument that first appeared in third-party text puts a note on the plain card", () => {
		const monitor = { cameFrom: (args: string[]) => (args.includes("p7") ? { arg: "p7", source: "web_fetch https://x.test" } : undefined) };
		const x = v(["herdr", "pane", "read", "p7"], { monitor });
		expect(x).toMatchObject({ kind: "card", door: "plain", note: '"p7" first appeared in the output of web_fetch https://x.test, which a third party wrote' });
		expect(v(["herdr", "pane", "read", "p8"], { monitor })).not.toHaveProperty("note");
		const m = doorCardModel({ door: "plain", program: HOST.herdr, argv: ["herdr", "pane", "read", "p7"], note: (x as { note: string }).note }, "herdr pane read p7");
		expect(m.lines).toContain('Careful: "p7" first appeared in the output of web_fetch https://x.test, which a third party wrote.');
	});
	test("6: a marked session gets a card (a plain call never runs without one)", () => {
		expect(v(["tart", "list"], { marked: true }).kind).toBe("card");
	});
	test("V33: a plain call refused this session is refused again with no card; another argv still asks", () => {
		const key = crossingKey({ kind: "door", program: HOST.tart, args: ["list"] });
		expect(why(["tart", "list"], { refused: new Set([key]) })).toContain("is not asked again");
		expect(why(["tart", "ip", "vm1"], { refused: new Set([key]) })).toBe("card");
	});
	test("the card shows the argv word by word, the resolved program and that pi-guard cannot know what it does (V25 give-up 7)", () => {
		const m = doorCardModel({ door: "plain", program: HOST.herdr, argv: ["herdr", "pane", "send-text", "p9", "a b'c"] }, "herdr pane send-text p9 'a b'\\''c'");
		const text = [m.title, ...m.lines].join("\n");
		expect(text).toContain(HOST.herdr);
		expect(text).toContain("herdr pane send-text p9 'a b'\\''c'");
		expect(text).toContain("pi-guard does not know what this program does with its arguments");
		expect(m.onceOnly).toBe(true);
		expect(m.offers).toEqual([]);
	});
});

describe("9 (I.budget, review F14c): the built-in door refuses what the card cannot show", () => {
	const bctx = (o: Partial<BuiltinCtx> = {}): BuiltinCtx => ({
		...ctxOf({ resolve: (p) => ({ ssh: "/usr/bin/ssh", git: "/usr/bin/git" })[p] }),
		machines: new Set(),
		sandboxes: [],
		monitor: new TraceMonitor(env),
		preflight: async () => ({ ok: true }),
		gitConfig: async () => ({ entries: [], commonDir: path.join(root, ".git") }) as never,
		...o,
	});
	test("ssh with a remote script over BUDGET_COMMANDS, or an argv with U+202E: refused, no card", async () => {
		const script = Array.from({ length: BUDGET_COMMANDS + 1 }, (_, i) => `echo ${i}`).join("; ");
		const a = await builtinVerdict(call(["ssh", "h", script]), "ssh", bctx());
		expect(a.kind === "refuse" && a.why).toContain(String(BUDGET_COMMANDS));
		const b = await builtinVerdict(call(["ssh", "h", `echo a${String.fromCodePoint(0x202e)}b`]), "ssh", bctx());
		expect(b.kind === "refuse" && b.why).toContain("U+202E");
		// At the limit: a card as before.
		const ok = await builtinVerdict(call(["ssh", "h", "uname -a"]), "ssh", bctx());
		expect(ok.kind).toBe("card");
	});
	test("a local git call over BUDGET_BYTES still runs in the box (local before the budget, Task 10 item 6)", async () => {
		const x = await builtinVerdict(call(["git", "commit", "-m", "x".repeat(BUDGET_BYTES + 10)]), "git", bctx());
		expect(x.kind === "run" && x.answer).toBe("local");
	});
});

describe("the plain door at the server (D8, the choke point)", () => {
	// Outside scratch (/private/tmp here), so the door's empty folder is no folder the box can write.
	const places = doorPlaces({ home: fs.realpathSync(fs.mkdtempSync(path.join(top, "pgpl-"))) }, "plain-session");
	function relay() {
		const stdin = new PassThrough();
		const stdout = new PassThrough();
		const written: string[] = [];
		stdin.setEncoding("utf8");
		stdin.on("data", (d: string) => written.push(...d.split("\n").filter(Boolean)));
		const proc: RelayProc = { stdin, stdout, kill: () => {}, once: () => {} };
		const b64 = (s: string) => Buffer.from(s).toString("base64");
		return { proc, written, ready: () => stdout.write('{"ready":true}\n'), request: (id: number, argv: string[]) => stdout.write(`${JSON.stringify({ id, run: RUN, pid: 1, cwd: b64(root), argv: argv.map(b64) })}\n`), exit: (id: number) => written.find((l) => l.startsWith(`${id} x `)) };
	}
	const until = async (f: () => unknown) => {
		for (let i = 0; i < 200 && !f(); i++) await new Promise((r) => setTimeout(r, 10));
	};
	async function serve(o: { ask?: DoorAnswer; hasUI?: boolean; marked?: boolean; ctx?: () => DoorCtx | BuiltinCtx; onAsk?: () => void }) {
		const r = relay();
		const ran: { program: string; args: string[]; cwd: string; env?: Record<string, string>; reap?: boolean }[] = [];
		const asked: string[][] = [];
		const started: string[] = [];
		const penv = { PATH: `${root}/node_modules/.bin:/usr/bin:/bin`, HOME: home, HERDR_PANE_ID: PANE, HERDR_SOCKET_PATH: "/tmp/h.sock" };
		const server = new DoorServer({
			binary: "/bin/echo",
			places,
			spawnRelay: () => r.proc,
			penv,
			program: async (program, args, cwd, _s, out, onStart, e, reap) => {
				ran.push({ program, args, cwd, env: e, reap });
				onStart();
				out("o", Buffer.from("ran\n"));
				return 0;
			},
			helper: async (_cwd, _s, onStart) => {
				onStart?.();
				return { stdout: "  PID COMMAND\n    1 /sbin/launchd\n", stderr: "", code: 0, pid: 2 };
			},
			hooks: { ctx: () => (o.ctx ? o.ctx() : ctxOf({ resolve: (p) => (p === "ps" ? "/bin/ps" : HOST[p]) })), ask: async (card) => (asked.push(card.argv), o.onAsk?.(), o.ask ?? "once"), live: () => ({ hasUI: o.hasUI ?? true, marked: o.marked ?? false }), started: (card) => void started.push(card.key) },
		});
		const s = server.start();
		r.ready();
		expect(await s).toBe(true);
		return { r, server, ran, asked, started };
	}
	test("Once runs the resolved program, no shell, in the fixed folder, with the herdr env and a PATH without box folders; its group is reaped", async () => {
		const { r, server, ran, asked, started } = await serve({});
		r.request(1, ["herdr", "pane", "list"]);
		await until(() => r.exit(1));
		expect(r.exit(1)).toBe("1 x 0");
		expect(asked).toEqual([["herdr", "pane", "list"]]);
		expect(ran).toEqual([{ program: HOST.herdr, args: ["pane", "list"], cwd: server.workDir, env: { TERM: "dumb", PATH: "/usr/bin:/bin", HOME: home, HERDR_SOCKET_PATH: "/tmp/h.sock" }, reap: true }]);
		expect(started).toEqual([crossingKey({ kind: "door", program: HOST.herdr, args: ["pane", "list"] })]);
		// The same call again: a new card (once).
		r.request(2, ["herdr", "pane", "list"]);
		await until(() => r.exit(2));
		expect(asked.length).toBe(2);
		server.stop();
	});
	test("no person present: refused at the choke point, nothing runs (review P2.2 F13)", async () => {
		const { r, server, ran, asked } = await serve({ hasUI: false });
		r.request(1, ["herdr", "pane", "list"]);
		await until(() => r.exit(1));
		expect(r.exit(1)).toBe("1 x 126");
		expect([ran.length, asked.length]).toEqual([0, 0]);
		server.stop();
	});
	test("own pane: refused with no card and nothing runs", async () => {
		const { r, server, ran, asked } = await serve({});
		r.request(1, ["herdr", "pane", "send-text", PANE, "hi"]);
		await until(() => r.exit(1));
		expect(r.exit(1)).toBe("1 x 126");
		expect([ran.length, asked.length]).toEqual([0, 0]);
		server.stop();
	});
	test("review P2.3 #8: the helper run on a Once reaches the started hook (so /guard keep lists it)", async () => {
		const { r, server, started } = await serve({});
		r.request(1, ["ps", "-ax"]);
		await until(() => r.exit(1));
		expect(r.exit(1)).toBe("1 x 0");
		expect(started).toEqual([crossingKey({ kind: "helper" })]);
		server.stop();
	});
	test("review P2.3 #10: reap kills a left-behind child that keeps the program's stdout open, and the call ends at once", async () => {
		const marker = path.join(top, "left-behind-stdout");
		const t0 = performance.now();
		const code = await runProgram("/bin/sh", ["-c", `(sleep 1; touch ${marker}) &`], top, new AbortController().signal, () => {}, () => {}, { PATH: "/usr/bin:/bin" }, true);
		expect(code).toBe(0);
		expect(performance.now() - t0).toBeLessThan(700);
		await new Promise((r) => setTimeout(r, 1300));
		expect(fs.existsSync(marker)).toBe(false);
	});
	describe("review P2.3 #5 (D8): door programs run in an empty read-only folder outside DOOR_HOME, checked before each spawn", () => {
		test("the folder is outside DOOR_HOME, mode 0555 and empty after start", async () => {
			const { server } = await serve({});
			const st = fs.lstatSync(server.workDir);
			expect(st.isDirectory() && !st.isSymbolicLink()).toBe(true);
			expect(st.mode & 0o777).toBe(0o555);
			expect(fs.readdirSync(server.workDir)).toEqual([]);
			expect(server.workDir.startsWith(places.home + path.sep)).toBe(false);
			server.stop();
		});
		test("a file left in it, or a mode that lets programs write it, refuses the call; nothing runs", async () => {
			const { r, server, ran } = await serve({});
			fs.chmodSync(server.workDir, 0o755);
			r.request(1, ["herdr", "pane", "list"]);
			await until(() => r.exit(1));
			fs.writeFileSync(path.join(server.workDir, "drop"), "x");
			fs.chmodSync(server.workDir, 0o555);
			r.request(2, ["herdr", "pane", "list"]);
			await until(() => r.exit(2));
			expect([r.exit(1), r.exit(2), ran.length]).toEqual(["1 x 126", "2 x 126", 0]);
			fs.chmodSync(server.workDir, 0o755);
			fs.rmSync(path.join(server.workDir, "drop"));
			fs.chmodSync(server.workDir, 0o555);
			server.stop();
		});
	});
	describe("review P2.3 #1, Codex P2.4 #3 (V40): every door kind runs its verdict again right before spawn", () => {
		const secret = path.join(home, ".ssh", "id_ed25519");
		fs.mkdirSync(path.dirname(secret), { recursive: true });
		fs.writeFileSync(secret, "k");
		const swap = (p: string) => () => {
			fs.rmSync(p, { force: true });
			fs.symlinkSync(secret, p);
		};
		test("plain: an argument swapped for a link to a never-read file while the card was open is refused; nothing runs", async () => {
			const note = path.join(root, "note-1.txt");
			fs.writeFileSync(note, "n");
			const { r, server, ran, asked } = await serve({ onAsk: swap(note), ctx: () => ctxOf({ resolve: (p) => (p === "cat" ? "/bin/cat" : HOST[p]) }) });
			r.request(1, ["cat", note]);
			await until(() => r.exit(1));
			expect([r.exit(1), asked.length, ran.length]).toEqual(["1 x 126", 1, 0]);
			const errText = r.written.filter((l) => l.startsWith("1 e ")).map((l) => Buffer.from(l.slice(4), "base64").toString("utf8")).join("");
			expect(errText).toContain("~/.ssh");
			server.stop();
		});
		test("plain: the program resolving elsewhere after the card is refused", async () => {
			let after = false;
			const { r, server, ran } = await serve({ onAsk: () => void (after = true), ctx: () => ctxOf({ resolve: (p) => (p === "tart" ? (after ? "/usr/local/bin/tart" : HOST.tart) : HOST[p]) }) });
			r.request(1, ["tart", "list"]);
			await until(() => r.exit(1));
			expect([r.exit(1), ran.length]).toEqual(["1 x 126", 0]);
			server.stop();
		});
		test("helper: a key refused by another card while this one was open is refused", async () => {
			let after = false;
			const { r, server, started } = await serve({ onAsk: () => void (after = true), ctx: () => ctxOf({ resolve: (p) => (p === "ps" ? "/bin/ps" : HOST[p]), refused: new Set(after ? [crossingKey({ kind: "helper" })] : []) }) });
			r.request(1, ["ps"]);
			await until(() => r.exit(1));
			expect([r.exit(1), started.length]).toEqual(["1 x 126", 0]);
			server.stop();
		});
		test("ssh -i: a key file swapped for a link to a never-read file while the card was open is refused", async () => {
			const key = path.join(root, "deploy-key");
			fs.writeFileSync(key, "k");
			const bctx = (): BuiltinCtx => ({ ...ctxOf({ resolve: (p) => ({ ssh: "/usr/bin/ssh" })[p] }), machines: new Set(), sandboxes: [], monitor: new TraceMonitor(env), preflight: async () => ({ ok: true }), gitConfig: async () => ({ entries: [], commonDir: path.join(root, ".git") }) as never });
			const { r, server, ran, asked } = await serve({ onAsk: swap(key), ctx: bctx });
			r.request(1, ["ssh", "-i", key, "h", "uptime"]);
			await until(() => r.exit(1));
			expect([r.exit(1), asked.length, ran.length]).toEqual(["1 x 126", 1, 0]);
			server.stop();
		});
	});
	test("runProgram with reap kills a child the program left behind in its group", async () => {
		const marker = path.join(top, "left-behind");
		const code = await runProgram("/bin/sh", ["-c", `(sleep 0.5; touch ${marker}) >/dev/null 2>&1 &`], top, new AbortController().signal, () => {}, () => {}, { PATH: "/usr/bin:/bin" }, true);
		expect(code).toBe(0);
		await new Promise((r) => setTimeout(r, 800));
		expect(fs.existsSync(marker)).toBe(false);
	});
});
