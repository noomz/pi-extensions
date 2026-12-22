/**
 * T24 P3.2 Task 9 (SPEC-boundary I.job, open item "tart run"): the verdict of bench/tart-job-probe.ts over what it saw.
 * PASS only when the VM booted, every new VM process was found by the door job's own scan, and the stop left nothing.
 */
export interface TartProbeFacts {
	/** tart ended before the VM answered (its exit code or signal, and the last log line). */
	exitedEarly?: string;
	/** `tart ip <vm>` answered within the wait. */
	ipSeen: boolean;
	/** Virtualization VM processes that appeared after the start (the VM's own). */
	vmPids: number[];
	/** Pids the door job's marker scan flagged. */
	flaggedPids: number[];
	/** Pids `guard-door --stop` reported still running. */
	leftAfterStop: number[];
	/** `tart list` shows the VM stopped after the stop. */
	vmStopped: boolean;
	/** None of vmPids still runs after the stop. */
	vmGone: boolean;
}

export function tartProbeVerdict(f: TartProbeFacts): { pass: boolean; why: string } {
	if (f.exitedEarly !== undefined) return { pass: false, why: `tart exited before the VM answered (${f.exitedEarly})` };
	if (!f.ipSeen) return { pass: false, why: "the VM did not answer tart ip in time" };
	if (!f.vmPids.length) return { pass: false, why: "no new Virtualization VM process was found" };
	const missed = f.vmPids.filter((p) => !f.flaggedPids.includes(p));
	if (missed.length) return { pass: false, why: `the VM process is not in the job: the scan did not flag pid ${missed.join(", ")} (flagged: ${f.flaggedPids.join(", ") || "none"})` };
	if (f.leftAfterStop.length) return { pass: false, why: `guard-door --stop left pid ${f.leftAfterStop.join(", ")} running` };
	if (!f.vmStopped || !f.vmGone) return { pass: false, why: "the VM still ran after the job was stopped" };
	return { pass: true, why: `VM pid ${f.vmPids.join(", ")} was in the job and stopped with it` };
}
