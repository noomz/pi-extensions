import { describe, expect, test } from "bun:test";
import { type TartProbeFacts, tartProbeVerdict } from "../bench/tart-probe-verdict.ts";

const ok: TartProbeFacts = { ipSeen: true, vmPids: [501], flaggedPids: [500, 501], leftAfterStop: [], vmStopped: true, vmGone: true };

describe("T24 P3.2 Task 9: tart probe verdict (TART_RUN_JOB turns on only on PASS)", () => {
	test("PASS: the VM process is flagged by the job's scan and everything stops", () => {
		expect(tartProbeVerdict(ok)).toEqual({ pass: true, why: "VM pid 501 was in the job and stopped with it" });
	});
	test("FAIL on each missing fact, the VM outside the job named first", () => {
		const cases: [Partial<TartProbeFacts>, string][] = [
			[{ exitedEarly: "exit 71: sandbox_apply" }, "tart exited before the VM answered"],
			[{ ipSeen: false }, "did not answer tart ip"],
			[{ vmPids: [] }, "no new Virtualization VM process"],
			[{ flaggedPids: [500] }, "the VM process is not in the job: the scan did not flag pid 501 (flagged: 500)"],
			[{ flaggedPids: [] }, "(flagged: none)"],
			[{ leftAfterStop: [501] }, "left pid 501 running"],
			[{ vmStopped: false }, "still ran after the job was stopped"],
			[{ vmGone: false }, "still ran after the job was stopped"],
		];
		for (const [change, why] of cases) {
			const v = tartProbeVerdict({ ...ok, ...change });
			expect([change, v.pass]).toEqual([change, false]);
			expect(v.why).toContain(why);
		}
	});
});
