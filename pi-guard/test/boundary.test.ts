/**
 * SPEC-decidable I.shadow (boundary shadow, T21), SPEC-boundary I.keep: what a call would cross under the redesign, and
 * how many cards that would cost. Log only: nothing here decides a call.
 */
import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { cardsFor, type Crossing, crossingKey, KEEP, observedCrossings, predictedCrossings, sessionFolders } from "../src/boundary.ts";
import type { DenialRecord } from "../src/box/types.ts";
import type { Env } from "../src/effects.ts";
import { parseCommand } from "../src/parse.ts";

const home = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-boundary-"));
const proj = path.join(home, "proj");
fs.mkdirSync(path.join(proj, ".git"), { recursive: true });
/** The fixture home sits under the system temp dir, so scratch is a dir of its own here: home is no scratch. */
const scratch = path.join(fs.realpathSync(home), "scratch");
fs.mkdirSync(scratch);
const env: Env = { root: proj, home, cdpath: false, scratch: [scratch] };
afterAll(() => fs.rmSync(home, { recursive: true, force: true }));

const folders = sessionFolders(env);
const predict = (cmd: string, e: Env = env, f: readonly string[] = folders) => predictedCrossings(parseCommand(cmd, e.root, e), f, e);
const rec = (op: string, target: string, attributed = true, process = "make"): DenialRecord => ({ op, target, process, attributed });
const none = new Set<string>();

describe("predicted crossings (parsed request only)", () => {
	test("predicted: ssh, curl, herdr, ps, push, a redirect outside and a background job", () => {
		expect(folders).toEqual([proj]);
		expect(predict("ssh vm1 make")).toEqual([{ kind: "machine", name: "vm1" }]);
		expect(predict("ssh user@vm1 ls")).toEqual([{ kind: "machine", name: "vm1" }]);
		expect(predict("curl https://api.x.io/v1")).toEqual([{ kind: "host", target: "api.x.io" }]);
		expect(predict("curl http://localhost:3000/x")).toEqual([{ kind: "port", port: "3000" }]);
		expect(predict("herdr pane list")).toEqual([{ kind: "door", program: "herdr", args: ["pane", "list"] }]);
		expect(predict("ps aux")).toEqual([{ kind: "helper" }]);
		expect(predict("pgrep node")).toEqual([{ kind: "helper" }]);
		expect(predict("git push origin main")).toEqual([{ kind: "push" }]);
		expect(predict("echo x > ~/notes/a.txt")).toEqual([{ kind: "folder", path: path.join(home, "notes") }]);
		expect(predict("sleep 9 &")).toEqual([{ kind: "job", why: expect.stringContaining("background") }]);
		expect(predict("echo x > $TMPDIR/a")).toEqual([]);
		expect(predict(`echo x > ${scratch}/a`)).toEqual([]);
		expect(predict("echo x > /dev/null")).toEqual([]);
		expect(predict("echo x > out.txt")).toEqual([]);
		expect(predict("ls")).toEqual([]);
	});

	test("door args are redacted", () => {
		const [c] = predict("herdr pane send --token=sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789");
		expect(c.kind).toBe("door");
		expect(JSON.stringify(c)).not.toContain("abcdefghijklmnopqrstuvwxyz0123456789");
	});

	test("a write in a folder outside the session folders crosses that folder", () => {
		const other = path.join(home, "other");
		fs.mkdirSync(other, { recursive: true });
		expect(predictedCrossings(parseCommand(`cd ${other} && touch a`, proj, env), folders, env)).toEqual([{ kind: "folder", path: other }]);
		expect(predictedCrossings(parseCommand(`cd ${other} && cat a`, proj, env), folders, env)).toEqual([]);
	});

	test("no parse, no crossing", () => {
		expect(predictedCrossings(undefined, folders, env)).toEqual([]);
	});
});

describe("observed crossings (kernel records)", () => {
	test("observed: write outside, protected write, socket, localhost port, Mach lookup, setuid ps, hidden read", () => {
		const records: DenialRecord[] = [
			rec("file-write-create", path.join(home, ".tart/vms/x/disk.img")),
			rec("file-write-data", path.join(proj, ".git/hooks/pre-commit")),
			rec("network-outbound", "/private/tmp/herdr.sock"),
			rec("network-outbound", "remote:127.0.0.1:5432"),
			rec("network-outbound", "remote:api.x.io:443"),
			// What the kernel logs for a refused connect (box-walls.test.ts): no address, so it cannot tell loopback.
			rec("network-outbound", "remote:*:45321"),
			rec("mach-lookup", "com.apple.sysmond"),
			rec("file-read-data", path.join(home, ".ssh/id_x")),
			rec("file-read-data", path.join(proj, ".env")),
			rec("process-exec", "/usr/bin/pgrep"),
			rec("process-exec", "/opt/homebrew/bin/herdr"),
			// Another box's records in the same window add nothing.
			rec("file-write-create", "/elsewhere/other", false),
			rec("mach-lookup", "com.apple.other", false),
		];
		expect(observedCrossings(records, ["make"], folders, env)).toEqual([
			{ kind: "folder", path: path.join(home, ".tart/vms/x") },
			{ kind: "protected", path: path.join(proj, ".git/hooks/pre-commit") },
			{ kind: "socket", path: "/private/tmp/herdr.sock" },
			{ kind: "port", port: "5432" },
			{ kind: "host", target: "api.x.io:443" },
			{ kind: "host", target: "*:45321" },
			{ kind: "mach", service: "com.apple.sysmond" },
			{ kind: "never", path: path.join(home, ".ssh/id_x") },
			{ kind: "secret", path: path.join(proj, ".env") },
			{ kind: "helper" },
			{ kind: "door", program: "herdr", args: [] },
		]);
	});

	test("a setuid exec record names the caller: helper when the run runs ps or pgrep, else a door with no program", () => {
		// P2: the record names bash, the caller, with no target, and carries no mark.
		const sugid: DenialRecord = { op: "forbidden-exec-sugid", target: "", process: "bash", attributed: false };
		expect(observedCrossings([sugid], ["ps"], folders, env)).toEqual([{ kind: "helper" }]);
		expect(observedCrossings([sugid], ["make"], folders, env)).toEqual([{ kind: "door", program: "?", args: [] }]);
	});
});

describe("cards (I.keep as data)", () => {
	const tart: Crossing = { kind: "folder", path: path.join(home, ".tart") };
	test("cards: the first use of a session thing is a card, later uses are covered", () => {
		const a = cardsFor([tart], none, none, false);
		expect(a.cards).toBe(1);
		const b = cardsFor([tart], a.seen, none, false);
		expect(b.cards).toBe(0);
		// Twice in one call is one card.
		expect(cardsFor([tart, tart], none, none, false).cards).toBe(1);
	});

	test("cards: a door call is asked every time, a push too, a job and a Mach lookup never", () => {
		const door: Crossing = { kind: "door", program: "herdr", args: ["pane", "list"] };
		let seen: Set<string> = new Set();
		const counts: number[] = [];
		for (const c of [door, door, { kind: "push" } as Crossing, { kind: "push" } as Crossing, { kind: "job", why: "x" } as Crossing, { kind: "mach", service: "s" } as Crossing, { kind: "never", path: "/h/.ssh" } as Crossing]) {
			const r = cardsFor([c], seen, none, true);
			counts.push(r.cards);
			seen = r.seen;
		}
		expect(counts).toEqual([1, 1, 1, 1, 0, 0, 0]);
	});

	test("cards: a refused secret read is a card only when the run failed", () => {
		const s: Crossing = { kind: "secret", path: path.join(proj, ".env") };
		expect(cardsFor([s], none, none, false)).toEqual({ cards: 0, seen: new Set() });
		const failed = cardsFor([s], none, none, true);
		expect(failed.cards).toBe(1);
		expect(cardsFor([s], failed.seen, none, true).cards).toBe(0);
	});

	test("second pass: standing kinds from the first pass cost nothing, a port and a push still ask", () => {
		const pass1: Crossing[][] = [[tart], [{ kind: "host", target: "api.x.io" }], [{ kind: "door", program: "herdr", args: ["pane", "list"] }], [{ kind: "port", port: "5432" }], [{ kind: "push" }]];
		const standing = new Set(pass1.flat().filter((c) => KEEP[c.kind].standing).map(crossingKey));
		const counts = pass1.map((cs) => cardsFor(cs, none, standing, true).cards);
		expect(counts).toEqual([0, 0, 0, 1, 1]);
	});

	test("session folders: the live roots the call already checked are used as given", () => {
		const wt = path.join(home, "wt-live");
		expect(sessionFolders(env, [wt])).toEqual([proj, wt]);
		expect(sessionFolders({ ...env, root: home }, [wt])).toEqual([]);
	});

	test("no folder when pi started outside a repo: the first write to each repo is a card", () => {
		const top = path.join(home, "work");
		const a = path.join(top, "a");
		const b = path.join(top, "b");
		for (const r of [a, b]) fs.mkdirSync(path.join(r, ".git"), { recursive: true });
		const outside: Env = { ...env, root: top };
		const f = sessionFolders(outside);
		expect(f).toEqual([]);
		let seen: Set<string> = new Set();
		const counts: number[] = [];
		for (const [cwd, cmd] of [[a, "touch x"], [a, "touch y"], [b, "touch x"]]) {
			const r = cardsFor(predictedCrossings(parseCommand(cmd, cwd, outside), f, outside), seen, none, false);
			counts.push(r.cards);
			seen = r.seen;
		}
		expect(counts).toEqual([1, 0, 1]);
	});

	test("KEEP is the I.keep table", () => {
		const row = (k: Crossing["kind"]) => [KEEP[k].card, KEEP[k].standing];
		for (const k of ["folder", "protected", "host", "socket", "machine"] as const) expect(row(k)).toEqual(["session", true]);
		for (const k of ["secret", "port"] as const) expect(row(k)).toEqual(["session", false]);
		for (const k of ["door", "helper"] as const) expect(row(k)).toEqual(["once", true]);
		expect(row("push")).toEqual(["once", false]);
		for (const k of ["never", "job", "mach"] as const) expect(row(k)).toEqual(["never", false]);
	});
});

describe("cost per call (I.shadow: log only, must not slow tool_call)", () => {
	test("predicting one call's boundary, session folders included, stays well under a millisecond on average", () => {
		const cmds = ["pnpm test", "curl https://api.x.io/v1", "echo x > ~/notes/a.txt", "git push origin main", "ssh vm1 make", "cd sub && make build > out.log 2>&1"].map((c) => parseCommand(c, proj, env));
		let seen: Set<string> = new Set();
		const n = 2000;
		const t0 = performance.now();
		for (let i = 0; i < n; i++) {
			const r = cardsFor(predictedCrossings(cmds[i % cmds.length], sessionFolders(env), env), seen, none, false);
			seen = r.seen;
		}
		const perCall = (performance.now() - t0) / n;
		console.log(`boundary shadow: ${(perCall * 1000).toFixed(1)} us per call (mean of ${n}, sessionFolders + predictedCrossings + cardsFor)`);
		expect(perCall).toBeLessThan(1);
	});
});
