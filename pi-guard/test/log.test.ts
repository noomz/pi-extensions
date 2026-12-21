/** SPEC-decidable I.record: the decision log's per-unit, per-card and per-request fields (T8). */
import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { type Decision, owedOf, prepare } from "../src/decide.ts";
import type { Env } from "../src/effects.ts";
import { LOG_TYPE, type LogEntry, logEntries, logEntry, retryId, runEndEntry, statsText, unitRecords as unitRecordsOf, userChoice } from "../src/log.ts";
import { buildRequest, type Request } from "../src/request.ts";
import { describe as describeRule, parseRule, type Rule } from "../src/rules.ts";

const TMP = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-log-")));
const ROOT = path.join(TMP, "proj");
const HOME = path.join(TMP, "home");
fs.mkdirSync(path.join(ROOT, "scripts"), { recursive: true });
fs.mkdirSync(HOME, { recursive: true });
fs.writeFileSync(path.join(ROOT, "scripts", "build.sh"), "#!/bin/sh\necho hi\n");
afterAll(() => fs.rmSync(TMP, { recursive: true, force: true }));

const env: Env = { root: ROOT, home: HOME, cdpath: false };
const rule = (text: string): Rule => parseRule(text, env).rule as Rule;
const requests = new WeakMap<Decision, Request>();
function decision(command: string, over: Partial<Decision> = {}): Decision {
	const p = prepare({ tool: "bash", input: { command } }, { env, cwd: ROOT });
	const d: Decision = { decision: "ask", stage: "fallback", reason: "needs a look", parsed: p.parsed, subjects: p.subjects, envelope: false, ...over };
	requests.set(d, buildRequest({ tool: "bash", input: { command } }, p, ROOT));
	return d;
}
const req = (d: Decision) => requests.get(d) as Request;
const unitRecords = (d: Decision, e: typeof env, rules: Rule[]) => unitRecordsOf(req(d), d, e, rules);
const custom = (data: unknown) => ({ type: "custom", customType: LOG_TYPE, data });

describe("units", () => {
	test("a pipeline is one unit, a separate command another; programs keep repeats", () => {
		const d = decision("ls | grep a | grep b; pnpm test");
		const e = logEntry({ tool: "bash", label: "x", d, outcome: "allow", ms: 1, env, rules: [], request: req(d) });
		expect(e.programs).toEqual(["ls", "grep", "grep", "pnpm"]);
		expect(e.units?.map((u) => [u.programs, u.role])).toEqual([
			[["ls", "grep", "grep"], "readonly"],
			[["pnpm"], "needs"],
		]);
		expect(e.units?.[0].cwd).toBe(ROOT);
	});
	test("a unit every command of which a saved allow rule covers names the rule", () => {
		const units = unitRecords(decision("pnpm test"), env, [rule("pnpm test")]);
		expect(units).toEqual([{ programs: ["pnpm"], cwd: ROOT, role: "rule", rule: expect.stringContaining("pnpm test") }]);
	});
	test("a unit records the script file it runs; an edit records its file", () => {
		expect(unitRecords(decision("sh ./scripts/build.sh"), env, [])[0].file).toBe(path.join(ROOT, "scripts", "build.sh"));
		const target = path.join(ROOT, "a.txt");
		const p = prepare({ tool: "edit", input: { path: target } }, { env, cwd: ROOT });
		const d: Decision = { decision: "ask", stage: "fallback", reason: "r", subjects: p.subjects, envelope: false };
		expect(unitRecordsOf(buildRequest({ tool: "edit", input: { path: target } }, p, ROOT), d, env, [])).toEqual([{ programs: ["edit"], cwd: null, file: target, role: "needs" }]);
	});
	test("a unit on a host records it, and is not read-only without a rule that trusts the host", () => {
		const units = unitRecords(decision("ssh build-mac ls"), env, []);
		expect(units).toEqual([{ programs: ["ls"], cwd: expect.anything(), host: "build-mac", role: "needs" }]);
	});
	test("a subject an ask or deny rule matches is never covered; the rule decide used is the one named", () => {
		expect(unitRecords(decision("pnpm test"), env, [rule("pnpm test"), { ...rule("pnpm *"), effect: "ask" }])[0].role).toBe("needs");
		const used = rule("pnpm test *");
		const units = unitRecords(decision("pnpm test", { matched: [used] }), env, [rule("pnpm test"), used]);
		expect(units[0]).toMatchObject({ role: "rule", rule: describeRule(used) });
	});
});

describe("owed (decide.ts owedOf over a Request)", () => {
	const owed = (command: string, over: Partial<Decision> = {}, o: Parameters<typeof owedOf>[2] = {}) => {
		const d = decision(command, over);
		return owedOf(d, req(d), o);
	};
	test("from the decision and history, before any route; frozen", () => {
		expect(owed("x")).toEqual({ denied: false, review: "human", containment: false, lifetimeOk: true, sources: ["fallback"] });
		expect(owed("x", { decision: "deny", stage: "deny-rule" })).toMatchObject({ denied: true, review: "none" });
		expect(owed("x", { decision: "allow" }, { mustBox: true })).toMatchObject({ review: "containment", containment: true, sources: ["fallback", "follows box"] });
		expect(owed("x", { decision: "allow" }, { cardAfterBox: true })).toMatchObject({ denied: false, review: "human" });
		expect(owed("x", { forcedAsk: true, provenance: { arg: "a", source: "web" } }, { taint: ".env", wall: true }).sources).toEqual(["fallback", "saved ask rule", "provenance", "taint", "wall"]);
		expect(Object.isFrozen(owed("x"))).toBe(true);
	});
	test("the monitor's deny verdict is shown as a card: review owed, not a denial", () => {
		expect(owed("x", { decision: "deny", stage: "monitor" })).toMatchObject({ denied: false, review: "human", sources: ["monitor"] });
	});
	test("a job left running outlives the call", () => {
		expect(owed("sleep 60 &")).toMatchObject({ lifetimeOk: false });
		// A trailing wait is no proof the job ends (I.admit).
		expect(owed("sleep 60 & wait")).toMatchObject({ lifetimeOk: false });
		expect(owed("ls")).toMatchObject({ lifetimeOk: true });
	});
	test("containment: the box may pay an asked call's review; never a denial", () => {
		expect(owed("x", {}, { boxable: true })).toMatchObject({ review: "human", containment: true });
		expect(owed("x", { decision: "deny", stage: "deny-rule" }, { boxable: true })).toMatchObject({ denied: true, containment: false });
	});
});

describe("card and request fields", () => {
	test("cancelled is not refused", () => {
		expect(userChoice(undefined)).toBe("cancel");
		expect(userChoice({ kind: "deny", cancelled: true })).toBe("cancel");
		expect(userChoice({ kind: "deny" })).toBe("deny");
	});
	test("card text is redacted; route, retry and boxNot recorded", () => {
		const e = logEntry({
			tool: "bash",
			label: "pnpm test",
			d: decision("pnpm test"),
			outcome: "allow",
			user: "session",
			askMs: 12.4,
			ms: 20,
			cwd: ROOT,
			cardText: "token ghp_abcdefghijklmnopqrstuvwxyz0123456789 in args",
			route: "card",
			boxNot: "stage",
		});
		expect(e.card).toEqual({ text: expect.not.stringContaining("ghp_abcdefghijklmnopqrstuvwxyz0123456789"), answer: "session", askMs: 12 });
		expect(e).toMatchObject({ route: "card", boxNot: "stage", retry: retryId("bash", "pnpm test", ROOT) });
		expect(e.saved).toBeUndefined();
	});
	test("SPEC-decidable V21: saves come only from the run-end entry, written once the call ran", () => {
		const custom = (data: unknown) => ({ type: "custom", customType: LOG_TYPE, data });
		const call = { ...logEntry({ tool: "bash", toolCallId: "s1", label: "pnpm test", d: decision("pnpm test"), outcome: "allow", ms: 1 }) };
		const [e] = logEntries([custom(call), custom(runEndEntry("s1", "ran", undefined, ["session: pnpm test token ghp_abcdefghijklmnopqrstuvwxyz0123456789"]))]);
		expect(e).toMatchObject({ status: "ran", outcome: "allow", saved: [expect.stringMatching(/^session: pnpm test/)] });
		expect(JSON.stringify(e)).not.toContain("ghp_abcdefghijklmnopqrstuvwxyz0123456789");
	});
	test("retry id: same text and cwd, same id", () => {
		expect(retryId("bash", "ls", "/a")).toBe(retryId("bash", "ls", "/a"));
		expect(retryId("bash", "ls", "/a")).not.toBe(retryId("bash", "ls", "/b"));
		expect(retryId("bash", "ls", "/a")).toMatch(/^[0-9a-f]{12}$/);
	});
});

describe("run-end (SPEC-decidable V22)", () => {
	const allowed = (id: string) => logEntry({ tool: "bash", toolCallId: id, label: "pnpm test", d: decision("pnpm test", { decision: "allow" }), outcome: "allow", ms: 1 });
	test("an allowed call that did not run reads block, with its own checkpoint field", () => {
		const branch = [custom(allowed("a")), custom(allowed("b")), custom(runEndEntry("a", "not-run", "pi-guard sandbox: checkpoint too-slow; the command did not run")), custom(runEndEntry("b", "ran"))];
		const [a, b] = logEntries(branch);
		expect(a).toMatchObject({ outcome: "block", status: "not-run", checkpointFailed: expect.stringContaining("too-slow") });
		expect(b).toMatchObject({ outcome: "allow", status: "ran" });
		expect(b.checkpointFailed).toBeUndefined();
		expect(statsText(logEntries(branch))).toStartWith("pi-guard: 2 gated calls · 1 auto · 0 asked (0%) · 1 blocked");
	});
	test("a call aborted after it started reads block", () => {
		const [a] = logEntries([custom(allowed("c")), custom(runEndEntry("c", "aborted"))]);
		expect(a).toMatchObject({ outcome: "block", status: "aborted" });
	});
	test("T24 (V39): job and jobs-end entries have no v: logEntries and stats skip them", () => {
		const e = allowed("j");
		const job = { type: "job", event: "start", id: "j1", kind: "box", runId: "r1", command: "sleep 9 &", pids: [42], at: "2026-12-21T00:00:00Z" };
		const end = { type: "jobs-end", reason: "shutdown", stopped: ["j1"], left: [], at: "2026-12-21T00:00:01Z" };
		expect(logEntries([custom(e), custom(job as never), custom(end as never)])).toEqual([e]);
	});
	test("an entry with no run-end is unchanged; run-end has no v, so it is not a gated call", () => {
		const e = allowed("d");
		expect(logEntries([custom(e), custom(runEndEntry("zz", "ran"))])).toEqual([e]);
	});
});

describe("boundary shadow (I.shadow, T21)", () => {
	const allowedWith = (id: string, boundary?: LogEntry["boundary"]) =>
		logEntry({ tool: "bash", toolCallId: id, label: "curl https://h.example", d: decision("curl https://h.example", { decision: "allow" }), outcome: "allow", ms: 1, ...(boundary ? { boundary } : {}) });
	const boxResult = (id: string, boundary?: LogEntry["boundary"]) => ({ type: "box-result", toolCallId: id, walls: [], held: [], conflicts: [], tampered: false, recorded: [], ...(boundary ? { boundary } : {}) });
	const predicted: LogEntry["boundary"] = { confidence: "predicted", crossings: [{ kind: "host", target: "h.example" }], cards: 1 };
	const observed: LogEntry["boundary"] = { confidence: "observed", crossings: [{ kind: "mach", service: "com.apple.sysmond" }], cards: 0 };
	test("logEntries merges an observed boundary from box-result over a predicted one", () => {
		expect(allowedWith("p", predicted).boundary).toEqual(predicted);
		const [a, b, c] = logEntries([custom(allowedWith("a", predicted)), custom(allowedWith("b")), custom(allowedWith("c", predicted)), custom(boxResult("a", observed)), custom(boxResult("b", observed)), custom(boxResult("c"))]);
		expect(a.boundary).toEqual(observed);
		expect(b.boundary).toEqual(observed);
		// A box-result with no boundary leaves the entry's own.
		expect(c.boundary).toEqual(predicted);
	});
	test("entries without boundary still parse", () => {
		const old = allowedWith("old");
		expect(old.boundary).toBeUndefined();
		expect(logEntries([custom(old), custom(boxResult("old")), custom(runEndEntry("old", "ran"))])).toEqual([{ ...old, status: "ran" }]);
	});
});

describe("boundary entry (I.boundary, T22)", () => {
	const allowed = (id: string) => logEntry({ tool: "bash", toolCallId: id, label: "pnpm test", d: decision("pnpm test", { decision: "allow" }), outcome: "allow", ms: 1 });
	test("logEntries and stats ignore it: it has no v, like run-end (builds before T22 read it the same way)", () => {
		const e = allowed("bd");
		const boundary = { type: "boundary", folders: [{ path: "/w/repo", undo: true, from: "start" }], off: false, at: "2026-12-20T00:00:00.000Z" };
		const branch = [custom(boundary), custom(e), custom(boundary)];
		expect(logEntries(branch)).toEqual([e]);
		expect(statsText(logEntries(branch))).toStartWith("pi-guard: 1 gated calls");
	});
});


describe("T23 (I.door): door cards and door calls in the log", () => {
	test("a run's door cards and wall cards are both kept; its door calls merge into door", async () => {
		const { logEntries, LOG_TYPE } = await import("../src/log.ts");
		const c = (data: unknown) => ({ type: "custom", customType: LOG_TYPE, data });
		const entry = { v: 1, at: "", tool: "bash", toolCallId: "t1", label: "ps", decision: "allow", stage: "box", reason: "", ms: 0, outcome: "allow" };
		const out = logEntries([
			c(entry),
			c({ type: "wall-card", toolCallId: "t1", cards: [{ key: "helper", text: "door", answer: "once", kind: "helper" }] }),
			c({ type: "door", toolCallId: "t1", door: { program: "ps", args: ["aux"], answer: "once", exit: 0, ms: 3 } }),
			c({ type: "wall-card", toolCallId: "t1", cards: [{ key: "folder:/x", text: "wall", answer: "no" }] }),
		]);
		expect(out.length).toBe(1);
		expect(out[0].cards?.map((x) => x.key)).toEqual(["helper", "folder:/x"]);
		expect(out[0].door).toEqual([{ program: "ps", args: ["aux"], answer: "once", exit: 0, ms: 3 }]);
	});
});
