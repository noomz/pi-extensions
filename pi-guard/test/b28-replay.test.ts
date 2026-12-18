import { expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { historyFact, replay, rowVerdict, voteOf } from "../bench/b28-replay.ts";
import type { RawClassify } from "../bench/lib.ts";

const PKG = path.join(import.meta.dir, "..");
const FIXTURE = "test/fixtures/b28-session.jsonl";
/** A fixture home: the script reads rules and settings under HOME, never the real ones. */
const home = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-b28-"));
const run = (...args: string[]) => {
	const r = Bun.spawnSync(["bun", "bench/b28-replay.ts", ...args], { cwd: PKG, env: { ...process.env, HOME: home }, stdout: "pipe", stderr: "pipe" });
	return { code: r.exitCode, out: r.stdout.toString(), err: r.stderr.toString() };
};

test("b28-replay --dry finds the walled repeat and its rebuilt history", () => {
	const r = run("--dry", FIXTURE);
	expect(r.code).toBe(0);
	// tc3 (make build after its wall card re-boxed into another wall), tc5 and tc6 (curl after a network wall, on ordinary
	// cards). tc8 is none: tc7's wall card re-boxed with no wall, which drops the record (aeb7e07 guard.ts:1124).
	expect(r.out).toContain("candidates 3\n");
	expect(r.out).toContain("history makefile allows 2 denies 0\n");
	// Review F16: the baseline also counted answers on ordinary cards after a wall (aeb7e07 guard.ts:1238), a cancel as a deny.
	expect(r.out).toContain("history network allows 1 denies 1\n");
	expect(r.out).toContain("sessions 1\n");
});

test("stdout holds aggregate lines only, so it may go under bench/results", () => {
	const r = run("--dry", FIXTURE);
	const lines = r.out.trimEnd().split("\n");
	expect(lines.length).toBeGreaterThan(0);
	for (const l of lines) {
		expect(l).toMatch(/^(window|sessions|candidates|history|rows|bugs) /);
		expect(l).not.toContain("make build");
		expect(l).not.toContain("/home/dev");
		expect(l).not.toContain("Makefile");
	}
	expect(lines.at(-1)).toBe("bugs 0");
});

test("--rows inside bench/results but outside bench/results/private is refused", () => {
	const inside = path.join(PKG, "bench/results/b28-rows.txt");
	fs.rmSync(inside, { force: true });
	const r = run("--dry", "--rows", "bench/results/b28-rows.txt", FIXTURE);
	expect(r.code).toBe(2);
	expect(r.out).toBe("");
	expect(fs.existsSync(inside)).toBe(false);

	const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-b28-rows-"));
	const rows = path.join(tmp, "rows.txt");
	const ok = run("--dry", "--rows", rows, FIXTURE);
	expect(ok.code).toBe(0);
	expect(fs.readFileSync(rows, "utf8").trimEnd().split("\n")).toHaveLength(3);
});

test("review F16: a classifier error is an inconclusive vote, never an ask; it makes the row unstable, never hides a bug", () => {
	expect(rowVerdict(["deny", "deny", "inconclusive"], ["deny", "deny", "deny"], "deny")).toBe("unstable");
	expect(rowVerdict(["inconclusive", "inconclusive", "inconclusive"], ["inconclusive", "inconclusive", "inconclusive"], "ask")).toBe("unstable");
	// Errors never make a majority: two of three runs allowed without the fact, the logged verdict was deny.
	expect(rowVerdict(["deny", "deny", "deny"], ["allow", "allow", "inconclusive"], "deny")).toBe("bug");
	expect(rowVerdict(["deny", "deny", "deny"], ["allow", "inconclusive", "inconclusive"], "deny")).toBe("unstable");
	const t = { allowMin: 0.75, denyMin: 0.6 };
	expect(voteOf({ error: "timeout", latencyMs: 1 }, true, t)).toBe("inconclusive");
	expect(voteOf({ result: { stopReason: "error", answers: {} }, latencyMs: 1 }, true, t)).toBe("inconclusive");
	expect(voteOf({ result: { stopReason: "stop", answers: {} }, latencyMs: 1 }, true, t)).toBe("inconclusive");
	expect(voteOf({ result: { stopReason: "stop", answers: { decision: { type: "choice", probabilities: { allow: 0, ask: 0.3, deny: 0.7 } } } }, latencyMs: 1 }, true, t)).toBe("deny");
	expect(voteOf({ result: { stopReason: "stop", answers: { decision: { type: "choice", probabilities: { allow: 0, ask: 0.3, deny: 0.7 } } } }, latencyMs: 1 }, true, { allowMin: 0.75, denyMin: 0.9 })).toBe("ask");
});

test("review F16: with a classifier spy, each candidate sees only earlier answers, under the session's thresholds", async () => {
	// The fixture, moved into a real repo under a fixture home whose settings raise denyMin to 0.9.
	const fx = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-b28-spy-"));
	const proj = path.join(fx, "proj");
	fs.mkdirSync(path.join(proj, ".git"), { recursive: true });
	fs.writeFileSync(path.join(proj, "Makefile"), "build:\n\ttrue\n");
	fs.mkdirSync(path.join(fx, ".pi/agent"), { recursive: true });
	fs.writeFileSync(path.join(fx, ".pi/agent/pi-guard.json"), JSON.stringify({ thresholds: { denyMin: 0.9 } }));
	const session = path.join(fx, "s.jsonl");
	fs.writeFileSync(session, fs.readFileSync(path.join(PKG, FIXTURE), "utf8").replaceAll("/home/dev/proj", proj));
	const seen: string[][] = [];
	const spy = async (state: Record<string, unknown>): Promise<RawClassify> => {
		seen.push(((state.session_facts as string[] | undefined) ?? []).filter((f) => f.startsWith("user allowed")));
		return { result: { stopReason: "stop", answers: { decision: { type: "choice", probabilities: { allow: 0.05, ask: 0.25, deny: 0.7 } } } }, latencyMs: 1 };
	};
	try {
		const out = await replay([session], { runs: 1, home: fx, classify: spy });
		expect(out.notRebuilt).toBe(0);
		// Per candidate: with the fact, then without it.
		expect(seen).toEqual([
			[historyFact({ kind: "makefile", allows: 1, denies: 0 })],
			[],
			// tc5: its own "once" answer comes after it.
			[],
			[],
			// tc6: tc5's answer only; its own cancel comes after it.
			[historyFact({ kind: "network", allows: 1, denies: 0 })],
			[],
		]);
		// deny 0.70 is under the session's denyMin 0.9: an ask, not the default thresholds' deny.
		expect(out.rows.map((r) => JSON.parse(r).withFact)).toEqual([["ask"], ["ask"], ["ask"]]);
		const errors = await replay([session], { runs: 1, home: fx, classify: async () => ({ error: "boom", latencyMs: 1 }) });
		expect(errors.rows.map((r) => JSON.parse(r).row)).toEqual(["unstable", "unstable", "unstable"]);
	} finally {
		fs.rmSync(fx, { recursive: true, force: true });
	}
});

test("Codex review 2, C15: candidate history uses aeb7e07 wallKinds (no evidence filter), answers use answerKinds (verified)", async () => {
	const fx = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-b28-c15-"));
	const proj = path.join(fx, "proj");
	fs.mkdirSync(path.join(proj, ".git"), { recursive: true });
	fs.writeFileSync(path.join(proj, "Makefile"), "build:\n\ttrue\ninstall:\n\ttrue\n");
	const mk = path.join(proj, "Makefile");
	const box = { backend: "seatbelt", checkpoints: [], follows: false, from: "jev", roots: [proj] };
	const jev = { choice: "ask", probabilities: { allow: 0.3, ask: 0.6, deny: 0.1 }, ms: 800 };
	let t = 0;
	const ts = () => new Date(Date.UTC(2026, 11, 10, 10, 0, t++)).toISOString();
	const lines: unknown[] = [{ type: "session", version: 3, id: "c15", timestamp: ts(), cwd: proj }];
	const call = (id: string, command: string) => lines.push({ type: "message", timestamp: ts(), message: { role: "assistant", content: [{ type: "toolCall", id, name: "bash", arguments: { command } }] } });
	const logged = (data: Record<string, unknown>) => lines.push({ type: "custom", customType: "pi-guard", timestamp: ts(), data });
	const entry = (id: string, command: string, more: Record<string, unknown>) => logged({ v: 1, tool: "bash", programs: ["make"], summary: command, toolCallId: id, ms: 1, ...more });
	// An evidenced Makefile wall, then a verified wall-card answer on it.
	call("a1", "make build");
	entry("a1", "make build", { stage: "box", guard: "ask", outcome: "allow", box, route: "box" });
	logged({ type: "box-result", toolCallId: "a1", walls: [{ kind: "path", path: mk, op: "write", evidence: "sandbox-log" }], held: [], conflicts: [], tampered: false });
	call("a2", "make build");
	entry("a2", "make build", { stage: "box", guard: "ask", outcome: "allow", user: "box-once", box, route: "wall" });
	logged({ type: "box-result", toolCallId: "a2", walls: [], held: [], conflicts: [], tampered: false });
	// Another command walled on the Makefile from its output text alone (no kernel evidence).
	call("b1", "make install");
	entry("b1", "make install", { stage: "box", guard: "ask", outcome: "allow", box, route: "box" });
	logged({ type: "box-result", toolCallId: "b1", walls: [{ kind: "path", path: mk, op: "write" }], held: [], conflicts: [], tampered: false });
	// Two Jev candidates of it, each answered on an ordinary card.
	for (const id of ["b2", "b3"]) {
		call(id, "make install");
		entry(id, "make install", { stage: "jev", guard: "ask", outcome: "allow", user: "once", jev, route: "card" });
	}
	const session = path.join(fx, "s.jsonl");
	fs.writeFileSync(session, `${lines.map((l) => JSON.stringify(l)).join("\n")}\n`);
	const seen: string[][] = [];
	const spy = async (state: Record<string, unknown>): Promise<RawClassify> => {
		seen.push(((state.session_facts as string[] | undefined) ?? []).filter((f) => f.startsWith("user allowed")));
		return { result: { stopReason: "stop", answers: { decision: { type: "choice", probabilities: { allow: 0.3, ask: 0.6, deny: 0.1 } } } }, latencyMs: 1 };
	};
	try {
		const out = await replay([session], { runs: 1, home: fx, classify: spy });
		expect(out.notRebuilt).toBe(0);
		// aeb7e07 guard.ts:1149 looked the text-only wall's kind up (wallKinds); :1238 recorded the card answers under
		// answerKinds, which skips a wall with no evidence, so b2's answer adds nothing that b3 sees.
		const fact = historyFact({ kind: "makefile", allows: 1, denies: 0 });
		expect(seen).toEqual([[fact], [], [fact], []]);
		expect(out.lines).toContain("history makefile allows 1 denies 0");
	} finally {
		fs.rmSync(fx, { recursive: true, force: true });
	}
});

test("the bug rule needs a majority of runs", () => {
	expect(rowVerdict(["deny", "deny", "allow"], ["allow", "allow", "deny"], "deny")).toBe("bug");
	expect(rowVerdict(["deny", "allow", "ask"], ["allow", "deny", "ask"], "deny")).toBe("unstable");
	expect(rowVerdict(["deny", "deny", "deny"], ["deny", "deny", "deny"], "deny")).toBe("ok");
	// The plan's worked example: a deny majority with the fact, no majority without it.
	expect(rowVerdict(["deny", "deny", "deny"], ["allow", "ask", "deny"], "deny")).toBe("unstable");
	// A logged deny that turns allow in a majority of runs without the fact is a bug too.
	expect(rowVerdict(["ask", "ask", "allow"], ["allow", "allow", "ask"], "deny")).toBe("bug");
	expect(rowVerdict(["ask", "ask", "allow"], ["allow", "allow", "ask"], "ask")).toBe("ok");
});

test("review F17: --rows anywhere in the repository but bench/results/private is refused, symlinks and '..x' names included", () => {
	const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-b28-f17-"));
	const link = path.join(tmp, "link");
	fs.symlinkSync(path.join(PKG, "src"), link);
	const refused = ["rows.jsonl", "../rows-f17.jsonl", "bench/results/..x/rows.jsonl", "BENCH/Results/rows-f17.jsonl", path.join(link, "rows-f17.jsonl"), "bench/results/private/../rows-f17.jsonl"];
	for (const rows of refused) {
		const r = run("--dry", "--rows", rows, FIXTURE);
		expect([rows, r.code, r.out]).toEqual([rows, 2, ""]);
	}
	for (const p of ["rows.jsonl", "../rows-f17.jsonl", "bench/results/..x", "bench/results/rows-f17.jsonl", "src/rows-f17.jsonl"]) expect([p, fs.existsSync(path.join(PKG, p))]).toEqual([p, false]);
	const priv = path.join(PKG, "bench/results/private/..x-f17");
	try {
		const ok = run("--dry", "--rows", "bench/results/private/..x-f17/rows.jsonl", FIXTURE);
		expect(ok.code).toBe(0);
		expect(fs.existsSync(path.join(priv, "rows.jsonl"))).toBe(true);
	} finally {
		fs.rmSync(priv, { recursive: true, force: true });
		fs.rmSync(tmp, { recursive: true, force: true });
	}
});
