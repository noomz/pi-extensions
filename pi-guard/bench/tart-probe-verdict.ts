/**
 * T24 P3.2 Task 9 (SPEC-boundary I.job, open item "tart run"): the verdict of bench/tart-job-probe.ts over what it saw.
 * I.job: a job is one pi-guard can find and end with everything it started. PASS only when the VM booted, the job's own
 * scan flagged tart, every new process that descends from tart and every new Virtualization VM process was flagged, and the
 * stop left nothing with the VM stopped. Owner 2026-12-22: no separate VM process (the VM runs in tart, as on this Mac in
 * three runs) is a pass, not a failure; a VM process the scan does not flag still fails.
 */
export interface TartProbeFacts {
	/** tart ended before the VM answered (its exit code or signal, and the last log line). */
	exitedEarly?: string;
	/** `tart ip <vm>` answered within the wait. */
	ipSeen: boolean;
	/** The tart process the probe started. */
	tartPid?: number;
	/** New processes that descend from tart (children, grandchildren, ...). */
	startedPids: number[];
	/** New Virtualization VM processes, wherever their parent. */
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
	if (f.tartPid === undefined || !f.flaggedPids.includes(f.tartPid)) return { pass: false, why: `tart itself is not in the job (pid ${f.tartPid ?? "unknown"}; flagged: ${f.flaggedPids.join(", ") || "none"})` };
	const missed = [...new Set([...f.startedPids, ...f.vmPids])].filter((p) => !f.flaggedPids.includes(p));
	if (missed.length) return { pass: false, why: `the VM process is not in the job: the scan did not flag pid ${missed.join(", ")} (flagged: ${f.flaggedPids.join(", ") || "none"})` };
	if (f.leftAfterStop.length) return { pass: false, why: `guard-door --stop left pid ${f.leftAfterStop.join(", ")} running` };
	if (!f.vmStopped || !f.vmGone) return { pass: false, why: "the VM still ran after the job was stopped" };
	const extra = [...new Set([...f.startedPids, ...f.vmPids])];
	return { pass: true, why: `tart pid ${f.tartPid} was in the job${extra.length ? ` with pid ${extra.join(", ")}` : " and started no other process (the VM runs in tart)"}, and the VM stopped with it` };
}
