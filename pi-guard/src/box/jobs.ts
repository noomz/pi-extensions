/**
 * SPEC-boundary I.job (T24, D2, D6, D7): jobs, the processes a boxed call left running in the sandbox. guard-door --scan
 * finds them by the markers their sandbox may write (each run's own, and the session's), --stop ends them, --alive tells
 * whether a recorded owner still runs. The table lists the session's jobs; each keeps its run's marker and pending walk
 * until it ends.
 */
import { execFile } from "node:child_process";
import fs from "node:fs";
import { printable } from "../ui.ts";

export interface JobProc {
	pid: number;
	ppid: number;
	pgid: number;
	/** The kernel's start time, "<sec>.<usec>": which process the pid names. */
	start: string;
	comm: string;
}

export interface Job {
	/** j1, j2… for box jobs, d1… for door jobs (P3.2), per session. */
	id: string;
	kind: "box" | "door";
	runId: string;
	command: string;
	startedAt: string;
	/** The run's marker: a scan of it finds this job's processes. */
	marker: string;
	/** The control no box writes; scans and stops of this job use it. */
	control: string;
	procs: JobProc[];
	/** The run's pending walk (links.ts), kept until the job ends. */
	walkFile: string;
	/** The scan at the call's end failed: listed until a later scan says whether it runs (review G1 F5.4). */
	unconfirmed?: true;
}

/** Runs guard-door with args: its exit code and stdout. */
export type JobRun = (args: string[]) => Promise<{ code: number; stdout: string }>;

export const JOB_STOP_GRACE_MS = 2_000;

/** A JobRun over the compiled guard-door, with an empty environment and a timeout (a hang is a failed scan). */
export function jobRunOf(bin: string, timeoutMs = 15_000): JobRun {
	return (args) =>
		new Promise((resolve) =>
			execFile(bin, args, { env: {}, timeout: timeoutMs, maxBuffer: 4 << 20 }, (err, stdout) => {
				const code = err ? (typeof (err as { code?: unknown }).code === "number" ? (err as { code: number }).code : -1) : 0;
				resolve({ code, stdout: String(stdout) });
			}),
		);
}

const START = /^\d+\.\d{6}$/;
const B64 = /^[A-Za-z0-9+/]*={0,2}$/;

/** guard-door's scan lines (index, pid, ppid, pgid, start, base64 comm, tab-separated); a malformed line is skipped. */
export function parseScan(stdout: string): { index: number; proc: JobProc }[] {
	const out: { index: number; proc: JobProc }[] = [];
	for (const line of stdout.split("\n")) {
		const f = line.split("\t");
		if (f.length !== 6) continue;
		const [index, pid, ppid, pgid] = f.slice(0, 4).map((x) => (/^\d+$/.test(x) ? Number(x) : Number.NaN));
		if ([index, pid, ppid, pgid].some((n) => !Number.isSafeInteger(n)) || pid <= 1 || !START.test(f[4]) || !B64.test(f[5])) continue;
		out.push({ index, proc: { pid, ppid, pgid, start: f[4], comm: Buffer.from(f[5], "base64").toString("utf8") } });
	}
	return out;
}

/** One scan: the flagged processes of each marker. Throws when the scan did not run cleanly (fail closed: no "none"). */
export async function scanJobs(run: JobRun, control: string, markers: readonly string[]): Promise<Map<string, JobProc[]>> {
	const found = new Map<string, JobProc[]>(markers.map((m) => [m, []]));
	if (!markers.length) return found;
	const r = await run(["--scan", control, ...markers]);
	if (r.code !== 0) throw new Error(`guard-door --scan exited ${r.code}`);
	for (const { index, proc } of parseScan(r.stdout)) found.get(markers[index] ?? "")?.push(proc);
	return found;
}

/** Stops every process the markers flag: what is left (empty when all ended). Throws when the stop did not run. */
export async function stopJobs(run: JobRun, control: string, markers: readonly string[], graceMs = JOB_STOP_GRACE_MS): Promise<JobProc[]> {
	if (!markers.length) return [];
	const r = await run(["--stop", String(graceMs), control, ...markers]);
	if (r.code === 0) return [];
	if (r.code === 3) return parseScan(r.stdout).map((h) => h.proc);
	throw new Error(`guard-door --stop exited ${r.code}`);
}

export type Liveness = "alive" | "gone" | "unknown";

/** Review G1 F4.2: gone only on guard-door's word (exit 1); anything else that is not alive is unknown, never gone. */
export async function ownerAlive(run: JobRun, owner: { pid: number; start: string }): Promise<Liveness> {
	if (!Number.isSafeInteger(owner.pid) || owner.pid <= 1 || !START.test(owner.start)) return "unknown";
	try {
		const r = await run(["--alive", String(owner.pid), owner.start]);
		return r.code === 0 ? "alive" : r.code === 1 ? "gone" : "unknown";
	} catch {
		return "unknown";
	}
}

/** pi-guard's own start time, from the kernel (node cannot read it; review G1 F4.1). */
export async function startOf(run: JobRun, pid: number): Promise<string | undefined> {
	try {
		const r = await run(["--start", String(pid)]);
		const s = r.stdout.trim();
		return r.code === 0 && START.test(s) ? s : undefined;
	} catch {
		return undefined;
	}
}

const firstLine = (s: string) => {
	const l = s.split("\n")[0] ?? "";
	return l.length > 80 ? `${l.slice(0, 79)}…` : l;
};

/** The job line the agent reads in the call's result. */
export const jobLine = (j: Job) =>
	j.unconfirmed
		? `pi-guard: the check for jobs this call left running failed; it is listed as ${j.id} and checked again after the next call. /guard jobs lists it.`
		: `pi-guard: this call left a job running in the sandbox: ${j.id} (${procsText(j.procs)}). /guard jobs lists it; it stops when the session ends.`;

export const procsText = (procs: readonly JobProc[]) => procs.map((p) => `${printable(p.comm)} ${p.pid}`).join(", ");

/**
 * The markers a scan or stop may name (traps of Task 5): one marker guard-door cannot lstat makes it exit 2 and scan or
 * stop nothing, so a job marker that is gone is left out; the session markers stay last (guard-door names a pid by the first
 * marker that flags it), each once, and only when it exists.
 */
export function presentMarkers(job: readonly string[], session: readonly string[] = []): string[] {
	const exists = (m: string) => fs.lstatSync(m, { throwIfNoEntry: false })?.isFile() === true;
	const s = [...new Set(session)].filter(exists);
	return [...new Set(job)].filter((m) => !s.includes(m) && exists(m)).concat(s);
}

/**
 * SPEC-boundary I.job (T24, D8, D9): DOOR_HOME/s/<name>.jobs, beside the door owner record: what a later session needs to
 * name, stop or adopt this session's jobs. sessionMarkers: this start's session marker and those of the starts it adopted.
 */
export interface JobRecord {
	session: string;
	name: string;
	owner: { pid: number; start: string };
	markers: string;
	control: string;
	sessionMarkers: string[];
	jobs: Job[];
	at: string;
	/** Set on an old start's record once a reload of the same pi took its jobs over (D8). */
	adoptedBy?: string;
}

/** A job record read back; undefined when it is not one (a hand-edited or partial file is never trusted as one). */
export function readJobRecord(file: string): JobRecord | undefined {
	try {
		const r = JSON.parse(fs.readFileSync(file, "utf8")) as Partial<JobRecord>;
		const str = (x: unknown): x is string => typeof x === "string";
		if (!str(r.session) || !str(r.name) || !str(r.markers) || !str(r.control) || !Array.isArray(r.jobs) || !Array.isArray(r.sessionMarkers)) return undefined;
		if (!r.owner || !Number.isSafeInteger(r.owner.pid) || !str(r.owner.start) || !r.sessionMarkers.every(str)) return undefined;
		const jobs = r.jobs.filter((j): j is Job => !!j && str(j.id) && str(j.marker) && str(j.control) && str(j.walkFile) && str(j.command) && str(j.runId) && Array.isArray(j.procs));
		return { ...(r as JobRecord), jobs };
	} catch {
		return undefined;
	}
}

/** Written whole (temp file, then rename), mode 0600. */
export function writeJobRecord(file: string, r: JobRecord): void {
	fs.writeFileSync(`${file}.tmp`, JSON.stringify(r), { mode: 0o600 });
	fs.renameSync(`${file}.tmp`, file);
}

/** D9: another start's jobs found at session start. owner "unknown" is never stopped and never swept. */
export interface Leftover {
	name: string;
	/** The owner pi's pid, as its record names it. */
	pid: number;
	owner: Liveness;
	jobs: Job[];
	/** What still runs under its markers after any stop. */
	procs: JobProc[];
	stopped: boolean;
}

/** The session's jobs. */
export class JobTable {
	private jobs = new Map<string, Job>();
	private next = { box: 1, door: 1 };

	add(j: Omit<Job, "id">): Job {
		const id = j.kind === "box" ? `j${this.next.box++}` : `d${this.next.door++}`;
		const job = { ...j, id };
		this.jobs.set(id, job);
		return job;
	}

	/** Adoption (D8): a job of an earlier load keeps its id; new ids start above it. */
	adopt(j: Job): void {
		this.jobs.set(j.id, j);
		const m = /^([jd])(\d+)$/.exec(j.id);
		if (m) {
			const k = m[1] === "j" ? "box" : "door";
			this.next[k] = Math.max(this.next[k], Number(m[2]) + 1);
		}
	}

	live(): Job[] {
		return [...this.jobs.values()];
	}

	get(id: string): Job | undefined {
		return this.jobs.get(id);
	}

	count(): number {
		return this.jobs.size;
	}

	/** A scan's hits by marker: a job none of whose processes is flagged any more has ended (removed and returned). */
	update(found: ReadonlyMap<string, JobProc[]>): Job[] {
		const ended: Job[] = [];
		for (const j of this.jobs.values()) {
			const procs = found.get(j.marker);
			if (procs === undefined) continue;
			if (procs.length) {
				j.procs = procs;
				delete j.unconfirmed;
			} else {
				this.jobs.delete(j.id);
				ended.push(j);
			}
		}
		return ended;
	}

	remove(id: string): void {
		this.jobs.delete(id);
	}

	clear(): void {
		this.jobs.clear();
		this.next = { box: 1, door: 1 };
	}

	/** One line per job: id, command first line (80 chars at most), pid and name of each process, start time. */
	viewLines(): string[] {
		return this.live().map((j) => `${j.id}  ${printable(firstLine(j.command))}  ${j.unconfirmed ? "(not checked yet)" : procsText(j.procs)}  since ${j.startedAt}`);
	}
}
