import { describe, expect, test } from "bun:test";
import { type TartProbeFacts, tartProbeVerdict } from "../bench/tart-probe-verdict.ts";

// The third owner run (2026-12-22): no process but tart itself appeared for the VM.
const inTart: TartProbeFacts = { ipSeen: true, tartPid: 86106, startedPids: [], vmPids: [], flaggedPids: [86106], leftAfterStop: [], vmStopped: true, vmGone: true };
const helper: TartProbeFacts = { ...inTart, startedPids: [501], vmPids: [502], flaggedPids: [86106, 501, 502] };

describe("T24 P3.2 Task 9: tart probe verdict (TART_RUN_JOB turns on only on PASS)", () => {
	test("PASS: the VM runs in tart, tart is flagged, everything stops (owner 2026-12-22)", () => {
		expect(tartProbeVerdict(inTart)).toEqual({ pass: true, why: "tart pid 86106 was in the job and started no other process (the VM runs in tart), and the VM stopped with it" });
	});
	test("PASS: tart's children and a separate VM process are all flagged", () => {
		expect(tartProbeVerdict(helper).pass).toBe(true);
	});
	test("FAIL on each missing fact", () => {
		const cases: [TartProbeFacts, string][] = [
			[{ ...inTart, exitedEarly: "exit 71: sandbox_apply" }, "tart exited before the VM answered"],
			[{ ...inTart, ipSeen: false }, "did not answer tart ip"],
			[{ ...inTart, flaggedPids: [] }, "tart itself is not in the job (pid 86106; flagged: none)"],
			[{ ...inTart, tartPid: undefined }, "tart itself is not in the job (pid unknown"],
			[{ ...helper, flaggedPids: [86106, 501] }, "the VM process is not in the job: the scan did not flag pid 502"],
			[{ ...helper, flaggedPids: [86106, 502] }, "the scan did not flag pid 501"],
			[{ ...inTart, leftAfterStop: [86106] }, "left pid 86106 running"],
			[{ ...inTart, vmStopped: false }, "still ran after the job was stopped"],
			[{ ...helper, vmGone: false }, "still ran after the job was stopped"],
		];
		for (const [facts, why] of cases) {
			const v = tartProbeVerdict(facts);
			expect([why, v.pass]).toEqual([why, false]);
			expect(v.why).toContain(why);
		}
	});
});
