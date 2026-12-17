import { expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { rowVerdict } from "../bench/b28-replay.ts";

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
	expect(r.out).toContain("candidates 1\n");
	expect(r.out).toContain("history makefile allows 1 denies 0\n");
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
	expect(fs.readFileSync(rows, "utf8").trimEnd().split("\n")).toHaveLength(1);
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
