/**
 * T24 Task 7 (I.job, D3, V36): the status line, the boundary view and the boundary prompt with jobs. Built from the
 * Boundary value only; with no jobs field set, each is what 9c73fae printed.
 */
import { describe, expect, test } from "bun:test";
import os from "node:os";
import { type Boundary, buildBoundary } from "../src/boundary.ts";
import { jobFormWhy } from "../src/admit.ts";
import { parseCommand } from "../src/parse.ts";
import { boundaryLines, boundaryPrompt, JOB_PROMPT_FORMS, JOB_PROMPT_REFUSED, jobsPromptLine, statusText } from "../src/ui.ts";

const t = { fg: (_c: string, s: string) => s, bold: (s: string) => s, bg: (_c: string, s: string) => s, inverse: (s: string) => s };
const c = { auto: 2, asking: 0, blocked: 1 };
const env = { root: os.tmpdir(), home: os.homedir(), cdpath: false };
const ESC = String.fromCharCode(27);

describe("T24 Task 7: status line", () => {
	test("jobs 1, a leftover, both; with neither (or zero and none) the 9c73fae text", () => {
		const base = statusText(c, false, t);
		expect(statusText(c, false, t, false, { mine: 1 })).toBe(`${base}  jobs 1`);
		expect(statusText(c, false, t, false, { mine: 0, leftovers: "1 left by an ended session, stopped" })).toBe(`${base}  1 left by an ended session, stopped`);
		expect(statusText(c, false, t, false, { mine: 2, leftovers: "1 running in another session" })).toBe(`${base}  jobs 2 · 1 running in another session`);
		expect(statusText(c, false, t, false, { mine: 0 })).toBe(base);
		expect(statusText(c, true, t, true)).toBe(statusText(c, true, t, true, undefined));
		expect(statusText(c, false, t, true, { mine: 1 })).toEndWith("  jobs 1");
	});
	test("a leftover's text goes through printable (no control character reaches the status line)", () => {
		expect(statusText(c, false, t, false, { mine: 0, leftovers: `x${ESC}[2Jy` })).not.toContain(ESC);
	});
});

describe("T24 Task 7: boundary view and prompt", () => {
	const b = buildBoundary(env, {});
	test("buildBoundary carries jobs, door jobs and jobs on / off; by default none of them", () => {
		expect([b.jobs, b.doorJobs, b.jobsOn, b.jobsOff]).toEqual([[], [], undefined, undefined]);
		const on = buildBoundary(env, { jobs: ["j1  sleep 9 &  sleep 42  since x"], jobsOn: true });
		expect([on.jobs, on.jobsOn, on.jobsOff]).toEqual([["j1  sleep 9 &  sleep 42  since x"], true, undefined]);
		expect(buildBoundary(env, { jobsOn: true, jobsOff: "/guard off" })).toMatchObject({ jobsOff: "/guard off" });
		expect(buildBoundary(env, { jobsOn: true, jobsOff: "/guard off" }).jobsOn).toBeUndefined();
	});
	test("the view lists jobs, says why they are off, and names door jobs outside the box", () => {
		const on: Boundary = { ...b, jobs: ["j1  sleep 9 &  sleep 42  since x"], jobsOn: true };
		expect(boundaryLines(on)).toContain("jobs: j1  sleep 9 &  sleep 42  since x");
		const off: Boundary = { ...b, jobsOff: "no Seatbelt sandbox here (Linux until T27)" };
		expect(boundaryLines(off)).toContain("jobs: off (no Seatbelt sandbox here (Linux until T27))");
		expect(boundaryLines(off).at(-1)).not.toContain("jobs");
		expect(boundaryLines({ ...b, doorJobs: ["d1 tart run vm"] })).toContain("outside the box: door jobs d1 tart run vm");
		expect(boundaryLines(b)).toContain("outside the box: nothing");
	});
	test("the prompt's jobs line: on, off with why, and none when the boundary says nothing about jobs", () => {
		expect(jobsPromptLine(true)).toBe("Jobs: a command ending in & (X &, nohup X &) runs in the sandbox as a job; it is listed and stopped when the session ends. Redirect its output to a file. setsid X and daemonize X stay refused. A program that must keep running outside the sandbox starts with `guard-door --job <program> <args>`: the owner is asked each time; it is listed and stopped when the session ends.");
		expect(jobsPromptLine(false, "/guard off")).toBe("Jobs: off (/guard off): commands that leave a process running are refused.");
		expect(boundaryPrompt({ ...b, jobsOn: true })).toContain(jobsPromptLine(true));
		expect(boundaryPrompt({ ...b, jobsOff: "/guard off" })).toContain(jobsPromptLine(false, "/guard off"));
		expect(boundaryPrompt(b)).not.toContain("Jobs:");
		expect(boundaryPrompt({ ...b, jobsOff: "a\nb" })).not.toContain("a\nb");
	});
});
describe("review C1 L1 (item C): the jobs prompt names only forms that run as jobs", () => {
	test("every form the prompt names is a job (jobFormWhy on macOS); every form it calls refused is not; setsid is never offered as a job", () => {
		const line = jobsPromptLine(true);
		for (const f of JOB_PROMPT_FORMS) {
			expect(line).toContain(f);
			expect(jobFormWhy(parseCommand(f.replace("X", "sleep 9"), env.root, env))).toBeDefined();
		}
		for (const f of JOB_PROMPT_REFUSED) {
			expect(line).toContain(f);
			expect(jobFormWhy(parseCommand(f.replace("X", "sleep 9"), env.root, env))).toBeUndefined();
		}
		expect(line.slice(0, line.indexOf(" stay refused")).replace(JOB_PROMPT_REFUSED.join(" and "), "")).not.toMatch(/setsid|daemonize/);
	});
});
