/**
 * Task 7: wall cards, box-write grants and learning (spec §6, §13, §14). Unit tests for walls.ts and the macOS
 * evidence parser, a darwin real run, and the extension flow with a fake backend whose overlay mode gives Linux-style
 * evidence (applyOverlay's held list) and whose in-place mode gives only output text.
 */
import { afterAll, beforeAll, describe, expect, spyOn, test } from "bun:test";
import { getAllTools } from "./builtin-tools.ts";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { createSeatbeltBackend, KeptLog, runBash, sandboxDenials, wallDenial } from "../src/box/seatbelt.ts";
import type { BoxBackend, BoxPolicy, Denial, Wall } from "../src/box/types.ts";
import { denialEvidence, logWalls, networkDenied, pathKind, recordedOf, verifyWall, wallAsk, wallAsks, wallFocus, wallKey } from "../src/box/walls.ts";
import { buildBoundary, KEEP } from "../src/boundary.ts";
import { containsNever } from "../src/box/policy.ts";
import { replayableSocket, socketAllows, socketAsk, socketDialer, socketDoorOnly } from "../src/box/sockets.ts";
import { DOOR_HOME_REL, MARKER_HOME_REL } from "../src/door/places.ts";
import { relatedKeys } from "../src/box/related.ts";
import { parseCommand } from "../src/parse.ts";
import { CheckpointStore } from "../src/checkpoint/store.ts";
import { KEY_SETTLE_MS } from "../src/ui.ts";

const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-walls-home-")));
const root = path.join(home, "proj");
fs.mkdirSync(path.join(root, "src"), { recursive: true });
fs.writeFileSync(path.join(root, "a.txt"), "a\n");
// A repo: a run in a folder that is in no repo writes nothing (runRoots).
execFileSync("git", ["init", "-q", "."], { cwd: root });
const boxDir = path.join(home, ".pi", "agent", "pi-guard", "box");
const configFile = path.join(home, ".pi", "agent", "pi-guard.json");
const rulesFile = path.join(home, ".pi", "agent", "pi-guard", "rules.json");
const homedir = spyOn(os, "homedir").mockReturnValue(home);
afterAll(() => {
	homedir.mockRestore();
	fs.rmSync(home, { recursive: true, force: true });
});

const env = { root, home, cdpath: false };
const basePolicy = (o: Partial<BoxPolicy> = {}): BoxPolicy => ({
	home,
	roots: [root],
	checkpointRoots: [root],
	project: [root],
	writable: [root],
	shared: [],
	readOnly: [path.join(root, "package.json")],
	allowExact: [],
	hidden: [],
	hiddenPatterns: [],
	ipcHidden: [],
	stripEnv: [],
	never: [],
	network: "none",
	...o,
});
const MAKEFILE = path.join(root, "Makefile");

describe("verifyWall", () => {
	const ev = (w: Wall): Wall => (w.kind === "path" ? { ...w, evidence: "overlay" } : w);
	test("a created Makefile with kernel evidence is grantable as makefile", () => {
		expect(verifyWall(ev({ kind: "path", path: MAKEFILE, op: "create" }), basePolicy(), env)).toEqual({ kind: "makefile", path: MAKEFILE });
	});
	test("a write to a read-only package.json with evidence is grantable", () => {
		expect(verifyWall(ev({ kind: "path", path: path.join(root, "package.json"), op: "write" }), basePolicy(), env)).toEqual({ kind: "package.json", path: path.join(root, "package.json") });
	});
	test("the same wall from output text alone grants nothing", () => {
		expect(verifyWall({ kind: "path", path: MAKEFILE, op: "create" }, basePolicy(), env)).toBeUndefined();
	});
	test("reads, network, other, outside the root, secrets, guard paths and plain files never verify", () => {
		const cases: Wall[] = [
			{ kind: "path", path: MAKEFILE, op: "read" },
			{ kind: "network" },
			{ kind: "other", text: "x" },
			{ kind: "path", path: path.join(home, ".zshrc"), op: "write" },
			{ kind: "path", path: path.join(root, ".env"), op: "write" },
			{ kind: "path", path: path.join(root, "src/a.ts"), op: "write" },
			{ kind: "path", path: path.join(root, ".pi/pi-guard.json"), op: "write" },
		];
		const policy = basePolicy({ readOnly: [path.join(root, "package.json"), path.join(root, "src/a.ts"), path.join(root, ".env"), path.join(root, ".pi")] });
		for (const w of cases) expect([w, verifyWall(ev(w), policy, env)]).toEqual([w, undefined]);
	});
	test("a write to a protected name is a grantable wall without a readOnly entry; node_modules and granted paths are not", () => {
		const policy = basePolicy({ readOnly: [] });
		expect(verifyWall(ev({ kind: "path", path: MAKEFILE, op: "write" }), policy, env)).toEqual({ kind: "makefile", path: MAKEFILE });
		expect(verifyWall(ev({ kind: "path", path: path.join(root, "node_modules/x/package.json"), op: "create" }), policy, env)).toBeUndefined();
		expect(verifyWall(ev({ kind: "path", path: MAKEFILE, op: "create" }), basePolicy({ allowExact: [MAKEFILE] }), env)).toBeUndefined();
	});
	test("a git control path under a read-only hooks dir verifies as .git/hooks", () => {
		const repo = fs.mkdtempSync(path.join(home, "repo-"));
		fs.mkdirSync(path.join(repo, ".git/hooks"), { recursive: true });
		spawnSync("git", ["init", "-q", repo]);
		const hooks = path.join(repo, ".git/hooks");
		const pol = basePolicy({ roots: [repo], writable: [repo], readOnly: [hooks, path.join(repo, ".git/config")] });
		const e = { root: repo, home, cdpath: false };
		expect(verifyWall(ev({ kind: "path", path: path.join(hooks, "pre-commit"), op: "create" }), pol, e)).toEqual({ kind: ".git/hooks", path: path.join(hooks, "pre-commit") });
		expect(verifyWall(ev({ kind: "path", path: path.join(repo, ".git/config"), op: "write" }), pol, e)).toEqual({ kind: ".git/config", path: path.join(repo, ".git/config") });
		expect(pathKind(path.join(repo, "GNUmakefile"), repo)).toBe("gnumakefile");
	});
});

describe("T22 wallAsk: grant target only from a tagged write record, folder offer one step wider at most (V32, V37, I.wall)", () => {
	const b = buildBoundary(env, {});
	const rec = (target: string, o: Partial<{ op: string; attributed: boolean }> = {}) => ({ op: "file-write-create", target, process: "mkdir", attributed: true, ...o });
	const h = (rel: string) => path.join(home, rel);
	test("the boundary's one folder is the repo", () => {
		expect(b.folders.map((f) => f.path)).toEqual([root]);
	});
	test("1: a record not attributed to this run (another run's tag, no tag, a time-window match) is told, never a target", () => {
		expect(wallAsk(rec(path.join(root, ".github"), { attributed: false }), b, env)).toEqual({ told: "not attributed to this run", refused: path.join(root, ".github") });
	});
	test("2: a refused setuid exec is told, never a target (its record carries no tag)", () => {
		expect("told" in wallAsk({ op: "forbidden-exec-sugid", target: "", process: "tart", attributed: false }, b, env)).toBe(true);
		expect("told" in wallAsk(rec("/bin/ps", { op: "process-exec*" }), b, env)).toBe(true);
	});
	test("3: an attributed create of <repo>/.scratch/t69/control/.github is the exact protected path, with undo", () => {
		const p = path.join(root, ".scratch/t69/control/.github");
		expect(wallAsk(rec(p), b, env)).toEqual({ kind: "protected", path: p, undo: true, refused: p });
	});
	test("4: an attributed write under ~/.tart/vms/mac_jr offers the folder holding it, then one step wider, no undo", () => {
		const p = h(".tart/vms/mac_jr/x");
		expect(wallAsk(rec(p), b, env)).toEqual({ kind: "folder", offers: [h(".tart/vms/mac_jr"), h(".tart/vms")], undo: false, refused: p });
	});
	test("5: a write under ~/.ssh or of ~/.zshrc is told with the never list entry", () => {
		expect(wallAsk(rec(h(".ssh/pg-live-probe")), b, env)).toEqual({ told: "never list: ~/.ssh", refused: h(".ssh/pg-live-probe"), final: true });
		expect(wallAsk(rec(h(".zshrc")), b, env)).toEqual({ told: "never list: ~/.zshrc", refused: h(".zshrc"), final: true });
	});
	test("6: no offer is home, /, a session folder's ancestor or a folder holding a never entry", () => {
		// ~/.config holds ~/.config/git: only ~/.config/foo is offered.
		expect(wallAsk(rec(h(".config/foo/a")), b, env)).toMatchObject({ kind: "folder", offers: [h(".config/foo")] });
		// The holder itself holds an entry (~/.config holds ~/.config/git): nothing offered, told.
		expect("told" in wallAsk(rec(h(".config/new.json")), b, env)).toBe(true);
		// A file directly in home: the holder is home.
		expect("told" in wallAsk(rec(h("notes.txt")), b, env)).toBe(true);
		// The wider folder is home: only the holder.
		expect(wallAsk(rec(h("work/a.txt")), b, env)).toMatchObject({ kind: "folder", offers: [h("work")] });
		expect(containsNever(home, env)).toBe(true);
		expect(containsNever(h(".tart"), env)).toBe(false);
		expect(containsNever(h(".cache"), env)).toBe(true); // ~/.cache/pre-commit is an exec dir
	});
	test("6a: secrets, guard paths, configured credentials, exec and $PATH dirs, system dirs and home are told, never offered", () => {
		const cred = h("creds/aws");
		const e = { ...env, pathDirs: [h("tools/bin")], credentialEnv: { AWS_SHARED_CREDENTIALS_FILE: cred } };
		for (const p of [path.join(root, ".env"), path.join(root, ".pi/pi-guard.json"), h(".pi/agent/x.json"), cred, h(".local/bin/tool"), h("tools/bin/x"), "/etc/hosts", "/Library/x", home])
			expect("told" in wallAsk(rec(p), b, e)).toBe(true);
	});
	test("7: a target that does not exist yet: the holder is its folder even when missing, the wider offer the holder's parent", () => {
		const p = h("missing/a/b/c");
		expect(wallAsk(rec(p), b, env)).toEqual({ kind: "folder", offers: [h("missing/a/b"), h("missing/a")], undo: false, refused: p });
	});
	test("8: git hooks and config are protected once only, and KEEP has a git-control rule that is never standing", () => {
		const hook = path.join(root, ".git/hooks/pre-commit");
		const config = path.join(root, ".git/config");
		expect(wallAsk(rec(hook), b, env)).toEqual({ kind: "protected", path: hook, undo: true, refused: hook, onceOnly: true });
		expect(wallAsk(rec(config, { op: "file-write-data" }), b, env)).toMatchObject({ kind: "protected", path: config, onceOnly: true });
		expect(KEEP.control).toEqual({ card: "once", standing: false });
	});
	test("G-P1.3-12: /tmp, the per-user temp root and /Volumes are never offered whole", () => {
		expect("told" in wallAsk(rec("/private/tmp/pg-g12"), b, env)).toBe(true);
		expect(wallAsk(rec("/private/var/folders/zz/pg-g12"), b, env)).toMatchObject({ kind: "folder", offers: ["/private/var/folders/zz"] });
		expect(wallAsk(rec("/Volumes/PGDisk/x"), b, env)).toMatchObject({ kind: "folder", offers: ["/Volumes/PGDisk"] });
	});
	test("G-P1.3-6: an exec dir reached through a link or spelled in another case, and <repo>/.PI/pi-guard.json, are never offered", () => {
		const real = h("my-bin-real");
		fs.mkdirSync(real, { recursive: true });
		fs.mkdirSync(h(".local"), { recursive: true });
		fs.symlinkSync(real, h(".local/bin"));
		try {
			expect("told" in wallAsk(rec(path.join(real, "sub/x")), b, env)).toBe(true);
			expect("told" in wallAsk(rec(h(".LOCAL/BIN/sub/x")), b, env)).toBe(true);
		} finally {
			fs.rmSync(h(".local/bin"));
		}
		expect(wallAsk(rec(path.join(root, ".PI/pi-guard.json")), b, env)).toMatchObject({ told: "pi-guard's own settings", final: true });
	});
	test("wallAsks: one per refused thing, deduplicated by key", () => {
		const out = wallAsks([rec(h(".tart/vms/mac_jr/a")), rec(h(".tart/vms/mac_jr/b")), rec(h(".ssh/x")), rec(h(".ssh/x"))], b, env);
		expect(out.length).toBe(2);
		expect(out.filter((a) => !("told" in a)).map((a) => wallKey(a as Parameters<typeof wallKey>[0]))).toEqual([`folder:${h(".tart/vms/mac_jr")}`]);
	});
});

describe("wallFocus", () => {
	test("always only after 3 allows and no denies", () => {
		expect(wallFocus({ allows: 0, denies: 0 })).toBe("once");
		expect(wallFocus({ allows: 2, denies: 0 })).toBe("once");
		expect(wallFocus({ allows: 3, denies: 0 })).toBe("always");
		expect(wallFocus({ allows: 5, denies: 1 })).toBe("once");
	});
});

/** A record captured from `log stream --style ndjson --predicate 'sender == "Sandbox"'` on macOS 27.2.1, plus a second process. */
const SAMPLE = [
	'{"messageType":"Error","eventType":"logEvent","processImagePath":"\\/kernel","senderImagePath":"\\/System\\/Library\\/Extensions\\/Sandbox.kext\\/Contents\\/MacOS\\/Sandbox","timestamp":"2026-12-06 15:57:05.423333+0700","eventMessage":"Sandbox: touch(51354) deny(1) file-write-create \\/private\\/tmp\\/claude-501\\/sbx\\/ro\\/st55","processID":0}',
	'{"messageType":"Error","eventType":"logEvent","timestamp":"2026-12-06 15:57:06-0130","eventMessage":"Sandbox: bash(51353) deny(1) file-write-data \\/Users\\/x\\/proj\\/My Makefile","processID":0}',
	'{"messageType":"Error","eventType":"logEvent","eventMessage":"Sandbox: logd_helper(53515) deny(1) file-read-data \\/Applications\\/X.app","processID":0}',
	"not json",
	'{"count":3,"finished":1}',
].join("\n");
const T1 = Date.parse("2026-12-06T15:57:05.423+07:00");
const T2 = Date.parse("2026-12-06T15:57:06.000-01:30");

describe("sandboxDenials (macOS sandbox log)", () => {
	test("parses process, pid, operation, path and time from recorded ndjson", () => {
		expect(sandboxDenials(SAMPLE)).toEqual([
			{ process: "touch", pid: 51354, op: "file-write-create", path: "/private/tmp/claude-501/sbx/ro/st55", time: T1, kernel: true },
			{ process: "bash", pid: 51353, op: "file-write-data", path: "/Users/x/proj/My Makefile", time: T2, kernel: false },
			{ process: "logd_helper", pid: 53515, op: "file-read-data", path: "/Applications/X.app", time: undefined, kernel: false },
		]);
	});
});

describe("network denials (macOS sandbox log)", () => {
	const line = (msg: string, ts: string) => JSON.stringify({ eventMessage: msg, timestamp: ts });
	const NET = [line("Sandbox: python3.12(8910) deny(1) network-outbound remote:*:45321", "2026-12-08 14:48:42.737275+0700"), line("Sandbox: node(9321) deny(1) network-outbound /private/tmp/s.sock", "2026-12-08 14:48:43.153311+0700")].join("\n");
	const t = Date.parse("2026-12-08T14:48:42.737+07:00");
	test("a network-outbound record parses with its address as the target", () => {
		expect(sandboxDenials(NET)).toEqual([
			{ process: "python3.12", pid: 8910, op: "network-outbound", path: "remote:*:45321", time: t, kernel: false },
			{ process: "node", pid: 9321, op: "network-outbound", path: "/private/tmp/s.sock", time: Date.parse("2026-12-08T14:48:43.153+07:00"), kernel: false },
		]);
	});
	test("networkDenied: only a network-outbound record inside the window counts", () => {
		const d = sandboxDenials(NET);
		expect(networkDenied(d, t - 1, t + 1)).toBe(true);
		expect(networkDenied(d, t + 5000, t + 6000)).toBe(false);
		expect(networkDenied(sandboxDenials(SAMPLE), 0, Date.now())).toBe(false);
		expect(networkDenied([{ process: "x", pid: 1, op: "network-outbound", path: "remote:*:1" }], 0, Date.now())).toBe(false);
	});
});

describe("logWalls", () => {
	test("the run's own records explain an unknown EPERM: a refused connect is a network wall, a write a text wall; devices and other windows are skipped", () => {
		const d: Denial[] = [
			{ process: "herdr", pid: 1, op: "network-outbound", path: "/Users/x/.config/herdr/herdr.sock", time: 10 },
			{ process: "tart", pid: 2, op: "file-write*", path: "/Users/x/.tart/vms/mac_jr", time: 11 },
			{ process: "tart", pid: 2, op: "file-write-data", path: "/Users/x/.tart/vms/mac_jr", time: 12 },
			{ process: "tart", pid: 2, op: "file-write-data", path: "/dev/dtracehelper", time: 11 },
			{ process: "cp", pid: 3, op: "file-write-data", path: "/Users/x/elsewhere", time: 99 },
			{ process: "cp", pid: 4, op: "file-write-data", path: "/Users/x/untimed" },
		];
		expect(logWalls(d, 0, 20)).toEqual([{ kind: "network" }, { kind: "other", text: "write /Users/x/.tart/vms/mac_jr (sandbox log)" }]);
		expect(logWalls(d, 50, 60)).toEqual([]);
	});
});

describe("denialEvidence", () => {
	test("G-P1.3-1 (V32): with this run's mark, only the kernel's own record with that mark is evidence", () => {
		const p = "/repo/Makefile";
		const d = (o: Partial<Denial>): Denial => ({ process: "make", pid: 1, op: "file-write-create", path: p, time: 5, ...o });
		expect(denialEvidence([d({ mark: "PG-other", kernel: true })], [p], 0, 10, "PG-mine")).toEqual([]);
		expect(denialEvidence([d({})], [p], 0, 10, "PG-mine")).toEqual([]);
		expect(denialEvidence([d({ mark: "PG-mine" })], [p], 0, 10, "PG-mine")).toEqual([]);
		expect(denialEvidence([d({ mark: "PG-mine", kernel: true })], [p], 0, 10, "PG-mine")).toEqual([p]);
		// No mark (bwrap, or a run before T21): the time window, as at aeb7e07.
		expect(denialEvidence([d({})], [p], 0, 10)).toEqual([p]);
	});
	const denials = sandboxDenials(SAMPLE);
	test("a write denial on the exact path inside the run's window, by any process, is evidence", () => {
		expect(denialEvidence(denials, ["/private/tmp/claude-501/sbx/ro/st55", "/Users/x/proj/My Makefile"], T1 - 1, T2 + 1)).toEqual(["/private/tmp/claude-501/sbx/ro/st55", "/Users/x/proj/My Makefile"]);
	});
	test("a denial outside the window, on another path, a read, or with no time is not", () => {
		expect(denialEvidence(denials, ["/private/tmp/claude-501/sbx/ro/st55"], T1 + 1, T2 + 1)).toEqual([]);
		expect(denialEvidence(denials, ["/Users/x/proj/My Makefile"], T1 - 1, T2 - 1)).toEqual([]);
		expect(denialEvidence(denials, ["/Users/x/proj/Makefile"], T1 - 1, T2 + 1)).toEqual([]);
		expect(denialEvidence(denials, ["/Applications/X.app"], 0, Date.now())).toEqual([]);
	});
	test("paths are compared canonically on both sides", () => {
		const tmp = fs.realpathSync(os.tmpdir());
		const viaLink = path.join(os.tmpdir(), "pi-guard-x", "Makefile");
		const real = path.join(tmp, "pi-guard-x", "Makefile");
		expect(denialEvidence([{ process: "touch", pid: 1, op: "file-write-create", path: real, time: 5 }], [viaLink], 0, 10)).toEqual([viaLink]);
	});
});

describe.if(process.platform === "darwin" && fs.existsSync("/usr/bin/sandbox-exec"))("darwin real run", () => {
	test("a boxed touch Makefile (a child process) is recorded by the per-run log stream and verifies", async () => {
		const proj = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-walls-real-")));
		const b = createSeatbeltBackend({ profileDir: path.join(home, "sb-real") });
		const pol = basePolicy({ roots: [proj], writable: [proj], readOnly: [] });
		const start = Date.now();
		const watch = await b.watch?.();
		expect(watch).toBeDefined();
		const w = b.wrap("touch Makefile; echo done", proj, pol, { shell: "/bin/bash", runId: "real1" });
		try {
			const r = await runBash(w.command, proj, 10_000);
			expect(r.out).toContain("Operation not permitted");
			expect(fs.existsSync(path.join(proj, "Makefile"))).toBe(false);
			const denials = (await watch?.collect()) ?? [];
			const file = path.join(proj, "Makefile");
			expect(denialEvidence(denials, [file], start, Date.now())).toEqual([file]);
			expect(verifyWall({ kind: "path", path: file, op: "create", evidence: "sandbox-log" }, pol, { root: proj, home, cdpath: false })).toEqual({ kind: "makefile", path: file });
		} finally {
			watch?.stop();
			w.cleanup();
			fs.rmSync(proj, { recursive: true, force: true });
		}
	}, 20_000);
});

// ---------------------------------------------------------------------------
// The extension flow
// ---------------------------------------------------------------------------

let overlay = false;
const uppers: string[] = [];
const policies: BoxPolicy[] = [];
const fake: BoxBackend = {
	name: "fake",
	available: () => true,
	wrap(command, _cwd, policy, o) {
		policies.push(policy);
		fs.mkdirSync(boxDir, { recursive: true });
		const file = path.join(boxDir, `${o.runId}.sb`);
		fs.writeFileSync(file, "");
		const quoted = `FAKEBOX '${command.replace(/'/g, "'\\''")}'`;
		if (!overlay) return { command: quoted, cleanup: () => fs.rmSync(file, { force: true }), mode: "in-place" };
		const runs = policy.roots.map((r) => ({ root: r, upper: fs.mkdtempSync(path.join(os.tmpdir(), "fake-upper-")), work: fs.mkdtempSync(path.join(os.tmpdir(), "fake-work-")) }));
		uppers.push(...runs.map((r) => r.upper));
		return { command: quoted, cleanup: () => fs.rmSync(file, { force: true }), mode: "overlay", overlay: runs };
	},
	walls(output) {
		const out: Wall[] = [];
		for (const m of output.matchAll(/^.*?: (\S+): Operation not permitted$/gm)) out.push({ kind: "path", path: m[1], op: "write" });
		if (output.includes("Could not resolve host")) out.push({ kind: "network" });
		if (output.includes("kind: PermissionDenied")) out.push({ kind: "other", text: "Error: Os { kind: PermissionDenied }", unknown: true });
		return out;
	},
	selfTest: async () => ({ ok: true, detail: "fake walls hold" }),
};
/** When set, the fake backend watches for denials: the run's watch returns these (made at collect time, from the run's start). */
let denials: ((start: number) => Denial[]) | undefined;
const watches: { stopped: boolean }[] = [];
const watching: BoxBackend = {
	...fake,
	async watch() {
		if (!denials) return undefined;
		const start = Date.now();
		const make = denials;
		const w = { stopped: false, collect: async () => ((w.stopped = true), make(start)), stop: () => void (w.stopped = true) };
		watches.push(w);
		return w;
	},
};
const store = new CheckpointStore(path.join(home, ".pi", "agent", "pi-guard", "checkpoints"), { home });

type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;
const handlers = new Map<string, Handler>();
const entries: { type: "custom"; customType: string; data: unknown }[] = [];
let clock = 0;
const held = new Set<() => void>();
const defer = (fn: () => void) => {
	const run = () => {
		held.delete(run);
		fn();
	};
	held.add(run);
	return () => void held.delete(run);
};
const pi = {
	on: (name: string, h: Handler) => void handlers.set(name, h),
	registerCommand: () => {},
	registerToolRenderer: () => {},
	getAllTools,
	exec: async () => ({ code: 1, stdout: "", stderr: "" }),
	appendEntry: (customType: string, data: unknown) => void entries.push({ type: "custom", customType, data }),
};
const theme = { fg: (_c: string, s: string) => s, bold: (s: string) => s, bg: (_c: string, s: string) => s, inverse: (s: string) => s };

interface Comp {
	render(w: number): string[];
	handleInput(d: string): void;
}
function mkCtx(o: { keys?: string[]; classify?: (...a: unknown[]) => Promise<unknown> } = {}) {
	const rendered: string[][] = [];
	const notes: { m: string; level?: string }[] = [];
	return {
		rendered,
		notes,
		cwd: root,
		hasUI: true,
		mode: "tui",
		isProjectTrusted: () => true,
		sessionManager: { getBranch: () => entries },
		modelRegistry: { findOfType: () => (o.classify ? {} : undefined), classify: o.classify },
		signal: undefined,
		ui: {
			theme,
			notify: (m: string, level?: string) => void notes.push({ m, level }),
			setStatus: () => {},
			input: async () => undefined,
			select: async () => undefined,
			confirm: async () => false,
			custom: (factory: (tui: unknown, theme: unknown, kb: unknown, done: (r: unknown) => void) => Comp) =>
				new Promise((resolve) => {
					const comp = factory({ requestRender: () => {} }, theme, {}, resolve);
					rendered.push(comp.render(80));
					clock += 1000;
					for (const k of o.keys ?? ["n"]) {
						comp.handleInput(k);
						clock += KEY_SETTLE_MS;
						for (const run of [...held]) run();
					}
				}),
		},
	};
}

const PY = "python3 - <<'PY'\nopen('a.txt','w').write('b')\nPY";
type Input = { command: string };
const call = (command: string, id: string) => ({ toolName: "bash", toolCallId: id, input: { command } as Input });
const result = (c: { toolCallId: string; input: Input }, text = "") => ({
	toolName: "bash",
	toolCallId: c.toolCallId,
	input: c.input,
	content: [{ type: "text", text }],
	structuredContent: { output: text, exit_code: 0 },
	isError: false,
});
type Blocked = { block?: boolean; reason?: string } | undefined;
const toolCall = (c: ReturnType<typeof call>, ctx = mkCtx()) => handlers.get("tool_call")?.(c, ctx) as Promise<Blocked>;
const toolResult = (r: ReturnType<typeof result>, ctx = mkCtx()) => handlers.get("tool_result")?.(r, ctx) as Promise<{ content?: { text: string }[] } | undefined>;

async function start(box?: unknown) {
	entries.length = 0;
	fs.mkdirSync(path.dirname(rulesFile), { recursive: true });
	fs.writeFileSync(configFile, JSON.stringify({ sandbox: "on", rules: ["bun test"] }));
	fs.writeFileSync(rulesFile, JSON.stringify(box ? { version: 1, rules: [], box } : { version: 1, rules: [] }));
	await handlers.get("session_start")?.({}, mkCtx());
}
const saved = () => JSON.parse(fs.readFileSync(rulesFile, "utf8")) as { rules: unknown[]; box?: { grants: { root: string; path: string }[]; answers: { root: string; kind: string; allows: number; denies: number }[] } };
const text = (lines: string[] | undefined) => (lines ?? []).join("\n");
/** The card wraps at 80 columns: compare without whitespace. */
const flat = (s: string) => s.replace(/\s+/g, "");

/** A boxed run (overlay) that creates a Makefile: applyOverlay holds it, the kernel-evidence wall. */
async function hitMakefileWall(cmd: string, id: string) {
	overlay = true;
	try {
		const c = call(cmd, id);
		expect(await toolCall(c)).toBeUndefined();
		expect(c.input.command).toStartWith("FAKEBOX ");
		fs.writeFileSync(path.join(uppers.at(-1) as string, "Makefile"), "all:\n");
		const r = await toolResult(result(c));
		expect(r?.content?.at(-1)?.text).toContain(`pi-guard sandbox blocked: create ${MAKEFILE}`);
		expect(fs.existsSync(MAKEFILE)).toBe(false);
	} finally {
		overlay = false;
	}
}

beforeAll(async () => {
	const mod = await import("../extensions/guard.ts");
	mod.createGuard(pi as never, { home, now: () => clock, defer, box: watching, checkpoints: store });
});

describe("wall cards", () => {
	test("a path wall followed by a re-run shows the wall card with the checkpoint line", async () => {
		await start();
		const cmd = `${PY}\n# w1`;
		await hitMakefileWall(cmd, "w1a");
		const rec = entries.map((e) => e.data as { type?: string; toolCallId?: string; box?: { checkpoints: string[] } }).find((d) => d.toolCallId === "w1a" && d.box);
		const ctx = mkCtx({ keys: ["n"] });
		await toolCall(call(cmd, "w1b"), ctx);
		expect(ctx.rendered.length).toBe(1);
		const card = text(ctx.rendered[0]);
		expect(flat(card)).toContain(flat(`The sandboxed run tried to create ${MAKEFILE}`));
		const id = rec?.box?.checkpoints[0] ?? "";
		expect(id.length).toBeGreaterThan(8);
		expect(flat(card)).toContain(flat(`checkpoint ${id.slice(0, 8)} was taken before the sandboxed attempt; /guard rollback undoes it`));
		expect(card).toContain("Allow in the box once");
		expect(card).toContain("Always in this project");
		expect(card).toContain("Deny");
	});

	test("Once re-boxes with the path in allowExact, and nothing is saved", async () => {
		await start();
		const cmd = `${PY}\n# once`;
		await hitMakefileWall(cmd, "o1");
		const ctx = mkCtx({ keys: ["y"] });
		const again = call(cmd, "o2");
		const n = policies.length;
		expect(await toolCall(again, ctx)).toBeUndefined();
		expect(again.input.command).toStartWith("FAKEBOX ");
		expect(policies.length).toBe(n + 1);
		expect(policies.at(-1)?.allowExact).toEqual([MAKEFILE]);
		expect(saved().box?.grants ?? []).toEqual([]);
		expect(saved().box?.answers).toEqual([{ root, kind: "makefile", allows: 1, denies: 0 }]);
		const log = entries.map((e) => e.data as Record<string, unknown>).find((d) => d.toolCallId === "o2" && d.v === 1);
		expect(log?.user).toBe("box-once");
		await toolResult(result(again));
		// The next boxed run of another command has no grant.
		await toolCall(call("python3 - <<'PY'\nopen('c.txt','w').write('b')\nPY", "o3"));
		expect(policies.at(-1)?.allowExact).toEqual([]);
	});

	test("Always saves the grant, and the next boxed run has it", async () => {
		await start();
		const cmd = `${PY}\n# always`;
		await hitMakefileWall(cmd, "a1");
		const again = call(cmd, "a2");
		expect(await toolCall(again, mkCtx({ keys: ["a"] }))).toBeUndefined();
		expect(again.input.command).toStartWith("FAKEBOX ");
		expect(policies.at(-1)?.allowExact).toEqual([MAKEFILE]);
		// SPEC-decidable V21: the grant is kept once the re-boxed run has run.
		expect(saved().box?.grants ?? []).toEqual([]);
		await toolResult(result(again));
		expect(saved().box?.grants).toEqual([{ root, path: MAKEFILE }]);
		await toolCall(call(`${PY}\n# later`, "a3"));
		expect(policies.at(-1)?.allowExact).toEqual([MAKEFILE]);
		// A new session reads the grant from the global rules file.
		await handlers.get("session_start")?.({}, mkCtx());
		await toolCall(call(`${PY}\n# next session`, "a4"));
		expect(policies.at(-1)?.allowExact).toEqual([MAKEFILE]);
	});

	test("Deny blocks", async () => {
		await start();
		const cmd = `${PY}\n# deny`;
		await hitMakefileWall(cmd, "d1");
		const again = call(cmd, "d2");
		const n = policies.length;
		const r = await toolCall(again, mkCtx({ keys: ["n"] }));
		expect(r?.block).toBe(true);
		expect(again.input.command).toBe(cmd);
		expect(policies.length).toBe(n);
		expect(saved().box?.answers).toEqual([{ root, kind: "makefile", allows: 0, denies: 1 }]);
	});

	test("three once-allows for makefile put the focus on Always; one deny keeps Allow once", async () => {
		await start({ grants: [], answers: [{ root, kind: "makefile", allows: 3, denies: 0 }] });
		await hitMakefileWall(`${PY}\n# f1`, "f1");
		const ctx = mkCtx({ keys: ["n"] });
		await toolCall(call(`${PY}\n# f1`, "f1b"), ctx);
		expect(text(ctx.rendered[0])).toContain("⏎ a  Always in this project");
		await start({ grants: [], answers: [{ root, kind: "makefile", allows: 3, denies: 1 }] });
		await hitMakefileWall(`${PY}\n# f2`, "f2");
		const ctx2 = mkCtx({ keys: ["n"] });
		await toolCall(call(`${PY}\n# f2`, "f2b"), ctx2);
		expect(text(ctx2.rendered[0])).toContain("⏎ y  Allow in the box once");
	});

	test("SPEC-decidable V28, B28: Jev's state carries no wall history for the call's kinds", async () => {
		await start({ grants: [], answers: [{ root, kind: "makefile", allows: 2, denies: 1 }] });
		await hitMakefileWall(`${PY}\n# jev`, "j1");
		let facts: unknown;
		const classify = async (_m: unknown, req: { state: { session_facts?: unknown } }) => {
			facts = req.state.session_facts;
			return { stopReason: "stop", answers: { decision: { type: "choice", choice: "ask", probabilities: { allow: 0.4, ask: 0.5, deny: 0.1 } } } };
		};
		await toolCall(call(`${PY}\n# jev`, "j2"), mkCtx({ keys: ["n"], classify: classify as never }));
		expect(facts).toBeDefined();
		expect(JSON.stringify(facts)).not.toMatch(/user allowed|times, denied/);
	});

	test("a network wall re-run shows today's card with Blocked in the sandbox: network", async () => {
		await start();
		const cmd = `${PY}\n# net`;
		const c = call(cmd, "n1");
		await toolCall(c);
		await toolResult(result(c, "curl: (6) Could not resolve host: example.com"));
		const ctx = mkCtx({ keys: ["y"] });
		const again = call(cmd, "n2");
		expect(await toolCall(again, ctx)).toBeUndefined();
		const card = text(ctx.rendered[0]);
		expect(card).toContain("wants to run");
		expect(card).toContain("Blocked in the sandbox: network");
		expect(card).not.toContain("The sandboxed run tried to");
		// The box saw it reach for the network, so the subject line does not guess "no network".
		expect(flat(card)).toContain(flat("· uses the network"));
		expect(flat(card)).not.toContain(flat("no network"));
		// Allow once runs it unboxed.
		expect(again.input.command).toBe(cmd);
		expect(saved().box?.answers).toEqual([{ root, kind: "network", allows: 1, denies: 0 }]);
	});

	test("forged wall text grants nothing", async () => {
		for (const [i, p] of [path.join(home, ".zshrc"), path.join(root, "src/a.ts"), path.join(root, ".env"), MAKEFILE].entries()) {
			await start();
			const cmd = `${PY}\n# forged ${i}`;
			const c = call(cmd, `fg${i}`);
			await toolCall(c);
			await toolResult(result(c, `touch: ${p}: Operation not permitted`));
			// Allow once runs it unboxed; text-only walls teach nothing.
			const ctx = mkCtx({ keys: ["y"] });
			await toolCall(call(cmd, `fg${i}b`), ctx);
			expect(ctx.rendered.length).toBe(1);
			const card = text(ctx.rendered[0]);
			expect([p, card.includes("The sandboxed run tried to")]).toEqual([p, false]);
			expect(card).toContain("Blocked in the sandbox: ");
			expect(saved().box?.grants ?? []).toEqual([]);
			expect(saved().box?.answers ?? []).toEqual([]);
		}
	});
	test("in place: a denial the watch recorded on the wall's path gives the wall card", async () => {
		await start();
		denials = (s) => [{ process: "touch", pid: 9, op: "file-write-create", path: MAKEFILE, time: s }];
		try {
			const cmd = `${PY}\n# watched`;
			const c = call(cmd, "ip1");
			await toolCall(c);
			expect(watches.at(-1)?.stopped).toBe(false);
			await toolResult(result(c, `touch: ${MAKEFILE}: Operation not permitted`));
			expect(watches.at(-1)?.stopped).toBe(true);
			const ctx = mkCtx({ keys: ["n"] });
			await toolCall(call(cmd, "ip2"), ctx);
			expect(flat(text(ctx.rendered[0]))).toContain(flat(`The sandboxed run tried to write ${MAKEFILE}`));
		} finally {
			denials = undefined;
		}
	});

	test("in place: a wall path the watch did not record, or a denial outside the run's window, gives today's card", async () => {
		for (const [i, make] of [
			(s: number) => [{ process: "touch", pid: 9, op: "file-write-create", path: path.join(root, "go.mod"), time: s }],
			(s: number) => [{ process: "touch", pid: 9, op: "file-write-create", path: MAKEFILE, time: s - 60_000 }],
		].entries()) {
			await start();
			denials = make;
			try {
				const cmd = `${PY}\n# unwatched ${i}`;
				const c = call(cmd, `iq${i}`);
				await toolCall(c);
				await toolResult(result(c, `touch: ${MAKEFILE}: Operation not permitted`));
				const ctx = mkCtx({ keys: ["n"] });
				await toolCall(call(cmd, `iq${i}b`), ctx);
				const card = text(ctx.rendered[0]);
				expect([i, card.includes("The sandboxed run tried to")]).toEqual([i, false]);
				expect(card).toContain("Blocked in the sandbox: ");
			} finally {
				denials = undefined;
			}
		}
	});

	test("in place: a network-outbound denial in a failed run's window is a network wall; the same command next gets today's card", async () => {
		await start();
		denials = (s) => [{ process: "python3", pid: 9, op: "network-outbound", path: "remote:*:5432", time: s }];
		try {
			const cmd = `${PY}\n# net denied`;
			const c = call(cmd, "nw1");
			await toolCall(c);
			const r = await toolResult({ ...result(c, "psql: could not reach the server"), structuredContent: { output: "psql: could not reach the server", exit_code: 2 }, isError: true } as never);
			expect(r?.content?.at(-1)?.text).toContain("pi-guard sandbox blocked: network access");
			expect(watches.at(-1)?.stopped).toBe(true);
			const ctx = mkCtx({ keys: ["n"] });
			await toolCall(call(cmd, "nw2"), ctx);
			const card = text(ctx.rendered[0]);
			expect(card.includes("The sandboxed run tried to")).toBe(false);
			expect(card).toContain("Blocked in the sandbox: ");
		} finally {
			denials = undefined;
		}
	});
	test("in place: a run that exited 0 with no path wall gets no network wall, and its watch is stopped", async () => {
		await start();
		denials = (s) => [{ process: "python3", pid: 9, op: "network-outbound", path: "remote:*:5432", time: s }];
		try {
			const c = call(`${PY}\n# net ok`, "nw3");
			await toolCall(c);
			const r = await toolResult(result(c, "done"));
			expect(r?.content).toBeUndefined();
			expect(watches.at(-1)?.stopped).toBe(true);
		} finally {
			denials = undefined;
		}
	});
	test("in place: a run that exited 0 with an EPERM naming no path reads the log; a refused connect is a network wall (feedback F1)", async () => {
		await start();
		denials = (s) => [{ process: "herdr", pid: 9, op: "network-outbound", path: "/Users/x/.config/herdr/herdr.sock", time: s }];
		try {
			const cmd = `${PY}\n# herdr`;
			const c = call(cmd, "uk1");
			await toolCall(c);
			const r = await toolResult(result(c, "Error: Os { code: 1, kind: PermissionDenied }"));
			expect(r?.content?.at(-1)?.text).toContain("pi-guard sandbox blocked: network access.");
			expect(watches.at(-1)?.stopped).toBe(true);
			const ctx = mkCtx({ keys: ["n"] });
			await toolCall(call(cmd, "uk2"), ctx);
			expect(text(ctx.rendered[0])).toContain("Blocked in the sandbox: ");
		} finally {
			denials = undefined;
		}
	});
	test("in place: the log names the write an unknown EPERM was, as text (feedback F4)", async () => {
		await start();
		denials = (s) => [{ process: "tart", pid: 9, op: "file-write*", path: "/Users/x/.tart/vms/mac_jr", time: s }];
		try {
			const c = call(`${PY}\n# tart`, "uk3");
			await toolCall(c);
			const r = await toolResult({ ...result(c, "Error: Os { kind: PermissionDenied }"), structuredContent: { output: "x", exit_code: 1 }, isError: true } as never);
			const last = r?.content?.at(-1)?.text ?? "";
			expect(last).toContain("pi-guard sandbox blocked: write /Users/x/.tart/vms/mac_jr (sandbox log).");
			expect(last).not.toContain("PermissionDenied }");
		} finally {
			denials = undefined;
		}
	});
	test("in place: an unknown EPERM the log does not confirm is no wall", async () => {
		await start();
		denials = () => [];
		try {
			const c = call(`${PY}\n# grep output`, "uk4");
			await toolCall(c);
			const r = await toolResult(result(c, "log.txt:3: kind: PermissionDenied"));
			expect(r?.content).toBeUndefined();
		} finally {
			denials = undefined;
		}
	});
	const failedResult = (c: ReturnType<typeof call>, out: string) => ({ ...result(c, out), structuredContent: { output: out, exit_code: 1 }, isError: true }) as never;
	test("a walled call's part, run alone, gets a plain card, not the box; another command is still boxed (feedback F2)", async () => {
		await start();
		const c = call(`${PY}\n# f2\nmkdir -p sub/.github`, "rel1");
		await toolCall(c);
		expect(c.input.command).toStartWith("FAKEBOX ");
		await toolResult(failedResult(c, "mkdir: sub/.github: Operation not permitted"));
		const n = policies.length;
		const again = call("mkdir -p sub/.github", "rel2");
		const ctx = mkCtx({ keys: ["n"] });
		await toolCall(again, ctx);
		expect(again.input.command.startsWith("FAKEBOX ")).toBe(false);
		expect(policies.length).toBe(n);
		expect(ctx.rendered.length).toBe(1);
		expect(text(ctx.rendered[0]).includes("The sandboxed run tried to")).toBe(false);
		const other = call("python3 - <<'PY'\nopen('f2.txt','w').write('b')\nPY", "rel3");
		await toolCall(other);
		expect(other.input.command).toStartWith("FAKEBOX ");
	});
	test("a wall the wall card can grant leaves no unit key: the part run alone is boxed again", async () => {
		await start();
		const cmd = `${PY}\n# grantable`;
		await hitMakefileWall(cmd, "rel7");
		const part = call(PY, "rel8");
		await toolCall(part);
		expect(part.input.command).toStartWith("FAKEBOX ");
	});
	test("a program the log saw refused gets a plain card on its next, different call (feedback F4)", async () => {
		await start();
		denials = (s) => [{ process: "tart", pid: 9, op: "file-write*", path: "/Users/x/.tart/vms/mac_jr", time: s }];
		try {
			const c = call("tart get mac_jr", "rel4");
			await toolCall(c);
			expect(c.input.command).toStartWith("FAKEBOX ");
			await toolResult(failedResult(c, "Error: Os { kind: PermissionDenied }"));
		} finally {
			denials = undefined;
		}
		const next = call("tart exec mac_jr sw_vers", "rel5");
		const ctx = mkCtx({ keys: ["n"] });
		await toolCall(next, ctx);
		expect(next.input.command.startsWith("FAKEBOX ")).toBe(false);
		expect(ctx.rendered.length).toBe(1);
		const plain = call("python3 - <<'PY'\nopen('f4.txt','w').write('b')\nPY", "rel6");
		await toolCall(plain);
		expect(plain.input.command).toStartWith("FAKEBOX ");
	});
	test.each(["ps aux", "pgrep -l tart", "herdr pane list"])("%s never runs in the box: it goes straight to a card (feedback F1, F4)", async (cmd) => {
		await start();
		const n = policies.length;
		const c = call(cmd, `host-${cmd}`);
		const ctx = mkCtx({ keys: ["n"] });
		await toolCall(c, ctx);
		expect(c.input.command.startsWith("FAKEBOX ")).toBe(false);
		expect(policies.length).toBe(n);
		expect(ctx.rendered.length).toBe(1);
	});
	test("a rule-allowed ps after a boxed run gets a card instead of the box (V17: no unboxed run without a person)", async () => {
		await start();
		fs.writeFileSync(configFile, JSON.stringify({ sandbox: "on", rules: ["bun test", "ps aux"] }));
		await handlers.get("session_start")?.({}, mkCtx());
		const first = call(`${PY}\n# taint`, "host-t1");
		await toolCall(first);
		expect(first.input.command).toStartWith("FAKEBOX ");
		await toolResult(result(first));
		const c = call("ps aux", "host-t2");
		const ctx = mkCtx({ keys: ["n"] });
		await toolCall(c, ctx);
		expect(c.input.command.startsWith("FAKEBOX ")).toBe(false);
		expect(ctx.rendered.length).toBe(1);
	});
	test("the watch is stopped when pi ends a boxed call without a result", async () => {
		await start();
		denials = () => [];
		try {
			const c = call(`${PY}\n# aborted`, "ab1");
			await toolCall(c);
			const w = watches.at(-1);
			expect(w?.stopped).toBe(false);
			await handlers.get("tool_execution_end")?.({ toolCallId: "ab1" }, mkCtx());
			expect(w?.stopped).toBe(true);
		} finally {
			denials = undefined;
		}
	});
});

describe("T21: read, exec and Mach records are recorded, never walls (I.record, V32)", () => {
	const base: Denial[] = [
		{ process: "python3", pid: 1, op: "file-write-create", path: MAKEFILE, time: 1500, mark: "PG-r1", kernel: true },
		{ process: "python3", pid: 1, op: "file-write-data", path: "/elsewhere/out.txt", time: 1500, mark: "PG-r1", kernel: true },
		{ process: "curl", pid: 2, op: "network-outbound", path: "remote:*:443", time: 1600, mark: "PG-r1", kernel: true },
	];
	const extra: Denial[] = [
		{ process: "cat", pid: 3, op: "file-read-data", path: path.join(home, ".ssh/id_test"), time: 1500, mark: "PG-r1", kernel: true },
		{ process: "bash", pid: 4, op: "process-exec*", path: "/usr/bin/osascript", time: 1500, mark: "PG-r1", kernel: true },
		{ process: "python3", pid: 1, op: "mach-lookup", path: "com.apple.sysmond", time: 1500, mark: "PG-r1", kernel: true },
	];
	const all = (ds: Denial[]) => ({
		evidence: denialEvidence(ds, [MAKEFILE], 1000, 2000),
		log: logWalls(ds, 1000, 2000),
		net: networkDenied(ds, 1000, 2000),
		related: relatedKeys([{ kind: "network" }], parseCommand("python3 x.py; curl https://x", root, env).commands, ds, 1000, 2000, [root]),
	});
	test("walls, evidence and related keys are the same with or without read, exec and Mach records", () => {
		const want = all(base);
		expect(want.evidence).toEqual([MAKEFILE]);
		expect(want.net).toBe(true);
		expect(all([...base, ...extra])).toEqual(want);
		expect(all([...extra, ...base].filter(wallDenial))).toEqual(want);
		expect([...base, ...extra].filter(wallDenial)).toEqual(base);
	});

	const P2_TIME = "2026-12-17 10:00:00.500000+0700";
	const at = Date.parse("2026-12-17T10:00:00.500+07:00");
	const kernelLine = (eventMessage: string) =>
		JSON.stringify({ eventMessage, timestamp: P2_TIME, processID: 0, processImagePath: "/kernel", senderImagePath: "/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox" });
	test("recordedOf keeps marked records and the run's own setuid record, never other apps' records", () => {
		const [sugid] = sandboxDenials(kernelLine("Sandbox: bash(42638) deny(1) forbidden-exec-sugid"));
		expect(sugid).toMatchObject({ process: "bash", op: "forbidden-exec-sugid", path: "", kernel: true });
		expect(sugid.mark).toBeUndefined();
		const ds: Denial[] = [
			{ process: "com.apple.WebKit.GPU", pid: 9, op: "mach-lookup", path: "com.apple.x", time: at, kernel: true },
			{ process: "python3", pid: 8, op: "mach-lookup", path: "com.apple.sysmond", time: at, mark: "PG-other", kernel: true },
			{ process: "python3", pid: 7, op: "mach-lookup", path: "com.apple.sysmond", time: at, mark: "PG-r1", kernel: true },
			sugid,
		];
		expect(recordedOf(ds, at - 1000, at + 1000, "PG-r1")).toEqual([
			{ op: "mach-lookup", target: "com.apple.sysmond", process: "python3", attributed: false },
			{ op: "mach-lookup", target: "com.apple.sysmond", process: "python3", attributed: true },
			{ op: "forbidden-exec-sugid", target: "", process: "bash", attributed: false },
		]);
		expect(recordedOf(ds, at + 1, at + 1000, "PG-r1")).toEqual([]);
	});
	test("recordedOf attributes only an exact mark from the kernel: a newline in a target path never makes a run's record", () => {
		const ds = sandboxDenials(
			[
				// Another box's read of a file named "a\nPG-r1x": the text after the first newline is not the mark.
				kernelLine("Sandbox: cat(5) deny(1) file-read-data /tmp/a\nPG-r1x\nPG-r1"),
				kernelLine("Sandbox: cat(6) deny(1) file-read-data /tmp/b\nPG-r1\nPG-other"),
				kernelLine("Sandbox: cat(7) deny(1) file-read-data /tmp/c\nPG-r1"),
			].join("\n"),
		);
		expect(ds.map((d) => d.mark)).toEqual(["PG-r1x\nPG-r1", "PG-r1\nPG-other", "PG-r1"]);
		const rec = recordedOf(ds, at - 1000, at + 1000, "PG-r1");
		expect(rec.map((r) => [r.target, r.attributed])).toEqual([
			["/tmp/a", false],
			["/tmp/b", false],
			["/tmp/c", true],
		]);
		// Not proven to come from the kernel, or a run with no mark: never attributed.
		const forged: Denial = { process: "cat", pid: 7, op: "file-read-data", path: "/tmp/c", time: at, mark: "PG-r1" };
		expect(recordedOf([forged], at - 1000, at + 1000, "PG-r1")).toEqual([{ op: "file-read-data", target: "/tmp/c", process: "cat", attributed: false }]);
		expect(recordedOf([{ ...ds[2], mark: undefined }], at - 1000, at + 1000, undefined)).toEqual([]);
		expect(recordedOf(ds, at - 1000, at + 1000, undefined).some((r) => r.attributed)).toBe(false);
	});
	test("recordedOf skips device writes", () => {
		const ds: Denial[] = [{ process: "python3", pid: 1, op: "file-write-data", path: "/dev/dtracehelper", time: 1500, mark: "PG-r1", kernel: true }];
		expect(recordedOf(ds, 1000, 2000, "PG-r1")).toEqual([]);
	});
});

describe("sandboxDenials: a target path cannot forge a header (review F8)", () => {
	const kernel = { processID: 0, processImagePath: "/kernel", senderImagePath: "/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox", timestamp: "2026-12-17 10:00:00.500000+0700" };
	const at = Date.parse("2026-12-17T10:00:00.500+07:00");
	const line = (eventMessage: string) => JSON.stringify({ ...kernel, eventMessage });
	test("a refused read whose path embeds a second header is never write evidence", () => {
		const ds = sandboxDenials(line("Sandbox: cat(99) deny(1) file-read-data /path/to/name(7) deny(1) file-write-create /repo/Makefile\nPG-run"));
		for (const d of ds) expect(d.op).toBe("file-read-data");
		expect(ds.some((d) => d.path === "/repo/Makefile")).toBe(false);
		expect(denialEvidence(ds, ["/repo/Makefile"], at - 1000, at + 1000)).toEqual([]);
		expect(ds.filter(wallDenial)).toEqual([]);
	});
	test("a header in a short process name is ambiguous too: no record", () => {
		expect(sandboxDenials(line("Sandbox: a(1) deny(1) file-write-data /x(99) deny(1) file-read-data /y\nPG-run"))).toEqual([]);
	});
	test("an operation that is no Sandbox operation token is no record", () => {
		expect(sandboxDenials(line("Sandbox: cat(9) deny(1) Not-An-Op /x"))).toEqual([]);
	});
	test("a process name with spaces and parentheses still parses (lazy up to the one header)", () => {
		const [d] = sandboxDenials(line("Sandbox: Google Chrome Helper (Renderer)(812) deny(1) file-write-create /Users/x/proj/My Makefile\nPG-r1"));
		expect(d).toMatchObject({ process: "Google Chrome Helper (Renderer)", pid: 812, op: "file-write-create", path: "/Users/x/proj/My Makefile", mark: "PG-r1" });
	});
	test("a write record cut at a newline in its path, or with no target, is no evidence", () => {
		const ds = sandboxDenials([line("Sandbox: cp(5) deny(1) file-write-create /repo/Makefile\nbackup\nPG-run"), line("Sandbox: cp(6) deny(1) file-write-create /repo/Other\nnot-a-mark"), line("Sandbox: cp(7) deny(1) file-write-create")].join("\n"));
		expect(denialEvidence(ds, ["/repo/Makefile", "/repo/Other", ""], at - 1000, at + 1000)).toEqual([]);
		// The run's own mark after the path keeps it evidence.
		const ok = sandboxDenials(line("Sandbox: cp(8) deny(1) file-write-create /repo/Makefile\nPG-run"));
		expect(denialEvidence(ok, ["/repo/Makefile"], at - 1000, at + 1000)).toEqual(["/repo/Makefile"]);
	});
});

describe("sandboxDenials: a newline at the end of a target cannot pass the run's mark (Gemini review G5)", () => {
	const kernel = { processID: 0, processImagePath: "/kernel", senderImagePath: "/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox", timestamp: "2026-12-17 10:00:00.500000+0700" };
	const at = Date.parse("2026-12-17T10:00:00.500+07:00");
	const line = (eventMessage: string) => JSON.stringify({ ...kernel, eventMessage });
	test("...tasks.json\\n\\nPG-run1 has no mark PG-run1, is not attributed and is no evidence", () => {
		const ds = sandboxDenials(line("Sandbox: touch(5) deny(1) file-write-create /repo/.vscode/tasks.json\n\nPG-run1"));
		expect(ds.length).toBe(1);
		expect(ds[0].mark).not.toBe("PG-run1");
		expect(recordedOf(ds, at - 1000, at + 1000, "PG-run1").filter((r) => r.attributed)).toEqual([]);
		expect(denialEvidence(ds, ["/repo/.vscode/tasks.json"], at - 1000, at + 1000)).toEqual([]);
	});
	test("control: one newline before the mark, and one trailing newline after it, keep the record attributed evidence", () => {
		for (const msg of ["Sandbox: touch(5) deny(1) file-write-create /repo/.vscode/tasks.json\nPG-run1", "Sandbox: touch(5) deny(1) file-write-create /repo/.vscode/tasks.json\nPG-run1\n", "Sandbox: touch(5) deny(1) file-write-create /repo/.vscode/tasks.json\nPG-run1\r\n"]) {
			const ds = sandboxDenials(line(msg));
			expect(ds[0].mark).toBe("PG-run1");
			expect(recordedOf(ds, at - 1000, at + 1000, "PG-run1")).toEqual([{ op: "file-write-create", target: "/repo/.vscode/tasks.json", process: "touch", attributed: true }]);
			expect(denialEvidence(ds, ["/repo/.vscode/tasks.json"], at - 1000, at + 1000)).toEqual(["/repo/.vscode/tasks.json"]);
		}
	});
});

describe("Gemini review G9 (T21): the record log is bounded and deduped, walls untouched", () => {
	const rec = (op: string, target: string, process = "cc", mark = "PG-r1", time = 5): Denial => ({ op, path: target, process, pid: 1, time, mark, kernel: true });
	test("recordedOf keeps one record per (op, target, process, attributed), with a count past one", () => {
		const denials = [rec("mach-lookup", "com.apple.lsd"), rec("mach-lookup", "com.apple.lsd"), rec("mach-lookup", "com.apple.lsd"), rec("mach-lookup", "com.apple.lsd", "ld"), rec("mach-lookup", "com.apple.lsd", "cc", "PG-other")];
		expect(recordedOf(denials, 0, 10, "PG-r1")).toEqual([
			{ op: "mach-lookup", target: "com.apple.lsd", process: "cc", attributed: true, count: 3 },
			{ op: "mach-lookup", target: "com.apple.lsd", process: "ld", attributed: true },
			{ op: "mach-lookup", target: "com.apple.lsd", process: "cc", attributed: false },
		]);
	});

	test("a capped watch buffer keeps every wall line and flags what it dropped", () => {
		const line = (msg: string) => JSON.stringify({ eventMessage: msg, timestamp: "2026-12-18 10:00:00.000000+0700", processID: 0, processImagePath: "/kernel", senderImagePath: "/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox" });
		const log = new KeptLog({ lines: 10, bytes: 1 << 20 });
		// Distinct targets: repeats of one record fold into one entry (Gemini review 2, G2-4).
		for (let i = 0; i < 50; i++) log.add(line(`Sandbox: cc(${i}) deny(1) mach-lookup com.apple.lsd${i}\nPG-r1`));
		log.add(line("Sandbox: cc(9) deny(1) file-write-create /repo/.git/hooks/x\nPG-r1"));
		log.add(line("Sandbox: cc(9) deny(1) network-outbound remote:*:443"));
		expect(log.truncated).toBe(true);
		const kept = log.denials();
		expect(kept.filter((d) => d.op === "mach-lookup")).toHaveLength(10);
		expect(kept.map((d) => d.op).filter((o) => o !== "mach-lookup")).toEqual(["file-write-create", "network-outbound"]);
		const small = new KeptLog({ lines: 10, bytes: 1 << 20 });
		small.add(line("Sandbox: cc(1) deny(1) mach-lookup com.apple.lsd\nPG-r1"));
		expect(small.truncated).toBe(false);
	});
});

describe("T23 P2.4: socket walls (I.door, I.wall, V20, V32, Open question 15)", () => {
	const sock = "/private/tmp/pg-live/s.sock";
	const rec = (target: string, attributed = true, process = "nc") => ({ op: "network-outbound", target, process, attributed });
	const b = buildBoundary(env, {});
	const penv = { PATH: "/usr/bin:/bin" };
	test("1, 3: an attributed connect record names one socket: a card with the session offer; unattributed: told; an IP target is no socket card", () => {
		expect(socketAsk(rec(sock), env, penv, () => "nc")).toEqual({ kind: "socket", path: sock, refused: sock, session: true, door: "nc" });
		expect(socketAsk(rec(sock, false), env, penv)).toEqual({ told: "not attributed to this run", refused: sock });
		expect(socketAsk(rec("remote:*:443"), env, penv)).toBeUndefined();
		expect(socketAsk({ op: "file-write-create", target: sock, process: "nc", attributed: true }, env, penv)).toBeUndefined();
		// Without socket cards (bwrap, doors off) the record is told as before.
		expect(wallAsk(rec(sock), b, env)).toEqual({ told: "refused network-outbound", refused: sock });
		const a = wallAsk(rec(sock), b, env, { penv });
		expect("told" in a ? undefined : wallKey(a)).toBe(`socket:${sock}`);
		expect(wallAsks([rec(sock), rec(sock)], b, env, { penv }).length).toBe(1);
	});
	test("2: herdr, IPC, pi-guard's own, docker, colima, OrbStack, Docker Desktop, tmux, hidden and never-list sockets are door only, in any spelling", () => {
		const uid = process.getuid?.() ?? 501;
		const p = { ...penv, XDG_CONFIG_HOME: "/private/tmp/xdg", HERDR_SOCKET_PATH: "/private/tmp/hx/herdr.sock", HERDR_SOCKET: "/private/tmp/hy/h.sock", SSH_AUTH_SOCK: "/private/tmp/agentdir/agent.sock", TMUX_TMPDIR: "/private/tmp/tmuxd" };
		const doorOnly = [
			path.join(home, ".config/herdr/herdr.sock"),
			path.join(home, ".CONFIG/HERDR/herdr.sock"),
			path.join(home, ".config/herdr/sessions/work/herdr.sock"),
			"/private/tmp/hx/herdr.sock",
			"/private/tmp/hx/herdr-client.sock",
			"/private/tmp/hy/h.sock",
			"/var/run/docker.sock",
			"/private/var/run/mDNSResponder",
			"/private/tmp/agentdir/agent.sock",
			path.join(home, DOOR_HOME_REL, "s/abcd1234.sock"),
			path.join(home, MARKER_HOME_REL, "x.sock"),
			path.join(home, ".docker/run/docker.sock"),
			path.join(home, ".colima/default/docker.sock"),
			path.join(home, ".orbstack/run/docker.sock"),
			path.join(home, "Library/Containers/com.docker.docker/Data/backend.sock"),
			`/private/tmp/tmux-${uid}/default`,
			"/private/tmp/tmuxd/tmux-1/default",
			path.join(home, ".ssh/cm-host.sock"),
			path.join(home, ".gnupg/S.gpg-agent"),
			path.join(home, ".pi/agent/x.sock"),
			path.join(home, ".config/kitty/kitty.sock"),
			"/private/tmp/xdg/herdr/sessions/w/x.sock",
			"/private/tmp/anywhere/herdr.sock",
			"/private/tmp/anywhere/HERDR-client.sock",
		];
		for (const s of doorOnly) expect([s, socketDoorOnly(s, env, p) !== undefined]).toEqual([s, true]);
		for (const s of [sock, path.join(root, "run/app.sock"), "/private/tmp/.s.PGSQL.5432"]) expect([s, socketDoorOnly(s, env, p)]).toEqual([s, undefined]);
		// A link to herdr's folder is matched by its target.
		fs.mkdirSync(path.join(home, ".config/herdr"), { recursive: true });
		const link = path.join(home, "herdr-link");
		fs.symlinkSync(path.join(home, ".config/herdr"), link);
		expect(socketDoorOnly(path.join(link, "herdr.sock"), env, p)).toBe("herdr's socket");
		const ask = socketAsk(rec(path.join(home, ".config/herdr/herdr.sock")), env, p, () => "nc");
		expect(ask).toEqual(expect.objectContaining({ session: false, door: "nc", doorOnly: "herdr's socket" }));
	});
	test("2 (review F10d): door per call only for a dialer found outside the box, not truncated, not refused, not a built-in door program", () => {
		const o = (real: string | undefined, writable = false) => ({ resolve: () => real, boxWritable: () => writable, refused: (n: string) => ["bash", "python3"].includes(n), noPlain: (n: string) => ["ssh", "rsync", "git", "herdr"].includes(n) });
		expect(socketDialer("nc", o("/usr/bin/nc"))).toBe("nc");
		expect(socketDialer("fifteen-chars-x", o("/usr/bin/x"))).toBeUndefined();
		expect(socketDialer("nc", o(undefined))).toBeUndefined();
		expect(socketDialer("nc", o("/usr/bin/nc", true))).toBeUndefined();
		expect(socketDialer("bash", o("/bin/bash"))).toBeUndefined();
		expect(socketDialer("py", o("/usr/bin/python3"))).toBeUndefined();
		for (const n of ["ssh", "rsync", "herdr"]) expect(socketDialer(n, o(`/usr/bin/${n}`))).toBeUndefined();
		for (const n of ["../x", ".hidden", "a b"]) expect(socketDialer(n, o("/usr/bin/x"))).toBeUndefined();
	});
	test("8, V20: a replayed answer and a profile's allows hold only answered paths the card would offer for the session", () => {
		expect(replayableSocket({ key: `socket:${sock}`, path: sock }, env, penv)).toBe(true);
		expect(replayableSocket({ key: `socket:${sock}x`, path: sock }, env, penv)).toBe(false);
		expect(replayableSocket({ key: "socket:rel.sock", path: "rel.sock" }, env, penv)).toBe(false);
		const herdr = path.join(home, ".config/herdr/herdr.sock");
		expect(replayableSocket({ key: `socket:${herdr}`, path: herdr }, env, penv)).toBe(false);
		expect(socketAllows([sock, sock, herdr, "/var/run/docker.sock", "rel.sock", '/tmp/a"b.sock'], env, penv)).toEqual([sock]);
	});
});
