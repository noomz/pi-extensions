/**
 * SPEC-boundary I.job (T24, D2, D6, D7): jobs, the processes a boxed call left running in the sandbox. guard-door --scan
 * finds them by the markers their sandbox may write (each run's own, and the session's), --stop ends them, --alive tells
 * whether a recorded owner still runs. The table lists the session's jobs; each keeps its run's marker and pending walk
 * until it ends.
 */
import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { doorJobFiles } from "../door/job.ts";
import { type DoorPlaces, doorJobDir, jobMarkerOf, markerOf, RUN_ID, session8 } from "../door/places.ts";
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

/** A door place name: <session8> or <session8>-<instance> (src/door/sweep.ts NAME). */
export const PLACE_NAME = /^[0-9a-f]{8}(?:-[0-9a-f]{8})?$/;

/** Review C1 H2, H3: one start's places, derived from DOOR_HOME and a checked name only (never read from a record). */
export interface NamedPlaces {
	name: string;
	markers: string;
	record: string;
	owner: string;
	sessionMarker: string;
}
export function namedPlaces(own: Pick<DoorPlaces, "socket" | "markers">, name: string): NamedPlaces | undefined {
	if (!PLACE_NAME.test(name)) return undefined;
	const sDir = path.dirname(own.socket);
	const markers = path.join(path.dirname(own.markers), name);
	return { name, markers, record: path.join(sDir, `${name}.jobs`), owner: path.join(sDir, `${name}.owner`), sessionMarker: jobMarkerOf({ markers }) };
}

/** The walk file of run runId (run.ts walkFile). */
export const jobWalkOf = (boxDir: string, runId: string) => path.join(boxDir, `${runId}.walk`);

/**
 * T24 P3.2 (D10, review G1 F6.6): a door job's marker and control are those of its id dN under some start's markers folder
 * (<start>/.dj-N/probe and /control), and it has no walk (walkFile ""); only then may its folder be removed.
 */
export function doorJobPathsOk(j: Pick<Job, "id" | "kind" | "marker" | "control" | "walkFile" | "runId">): boolean {
	const m = /^d([1-9]\d{0,8})$/.exec(j.id);
	if (!m || j.kind !== "door" || j.walkFile !== "" || !RUN_ID.test(j.runId)) return false;
	const start = path.dirname(path.dirname(j.marker));
	if (!PLACE_NAME.test(path.basename(start))) return false;
	const f = doorJobFiles(doorJobDir({ markers: start }, Number(m[1])));
	return j.marker === f.marker && j.control === f.control;
}

/** A job's own paths are derived ones, by its kind. */
export const ownPathsOk = (j: Job, boxDir: string) => (j.kind === "door" ? doorJobPathsOk(j) : jobPathsOk(j, boxDir));

/** T24 P3.2 (review G1 F6.6): one scan or stop: a control and the markers scanned with it. */
export interface ScanGroup {
	control: string;
	markers: string[];
}

/**
 * Scans and stops grouped by control: the box jobs and the session markers with the session's control, each door job alone
 * with its own control (never the session's). Groups with no marker left are dropped (one missing marker makes guard-door
 * scan nothing).
 */
export function jobGroups(jobs: readonly Job[], sessionControl: string, sessionMarkers: readonly string[] = []): ScanGroup[] {
	const out: ScanGroup[] = [{ control: sessionControl, markers: presentMarkers(jobs.filter((j) => j.kind === "box").map((j) => j.marker), sessionMarkers) }];
	for (const j of jobs) if (j.kind === "door") out.push({ control: j.control, markers: presentMarkers([j.marker]) });
	return out.filter((g) => g.markers.length);
}

/** One scan per group, merged by marker. Throws when any scan did not run cleanly. */
export async function scanGroups(run: JobRun, groups: readonly ScanGroup[]): Promise<Map<string, JobProc[]>> {
	const found = new Map<string, JobProc[]>();
	// Gemini review #6: every group is scanned; a failure throws only after all of them ran.
	let error: unknown;
	for (const g of groups) {
		try {
			for (const [m, procs] of await scanJobs(run, g.control, g.markers)) found.set(m, procs);
		} catch (e) {
			error ??= e;
		}
	}
	if (error !== undefined) throw error;
	return found;
}

/** One stop per group: what is left over all of them. Throws when any stop did not run. */
export async function stopGroups(run: JobRun, groups: readonly ScanGroup[], graceMs = JOB_STOP_GRACE_MS): Promise<JobProc[]> {
	const left: JobProc[] = [];
	// Gemini review #6: one group that cannot be stopped never keeps the others running.
	let error: unknown;
	for (const g of groups) {
		try {
			left.push(...(await stopJobs(run, g.control, g.markers, graceMs)));
		} catch (e) {
			error ??= e;
		}
	}
	if (error !== undefined) throw error;
	return left;
}

/**
 * Review C1 H3: a job's marker and walk are the ones derived from its run id (a marker under some start's markers folder,
 * the walk in boxDir); only then may its marker folder be removed or its walk closed.
 */
export function jobPathsOk(j: Pick<Job, "runId" | "marker" | "walkFile">, boxDir: string): boolean {
	if (!RUN_ID.test(j.runId) || j.walkFile !== jobWalkOf(boxDir, j.runId)) return false;
	const start = path.dirname(path.dirname(j.marker));
	return PLACE_NAME.test(path.basename(start)) && j.marker === markerOf({ markers: start }, j.runId);
}

const isProc = (p: unknown): p is JobProc => {
	const x = p as JobProc;
	return !!x && [x.pid, x.ppid, x.pgid].every(Number.isSafeInteger) && typeof x.start === "string" && START.test(x.start) && typeof x.comm === "string";
};

/**
 * Review C1 H2, H3 (D9): a job record read back is one only when every path it names is derived: its name is the file's,
 * its session's hash starts that name, its control is this home's, its session markers are of starts of the same session
 * (a reload it adopted shares the prefix; another session never does), and each job's marker, control and walk are those
 * of its run id under such a start. Anything else (a hand-edited, partial or crossed file) is not a record: undefined,
 * and the caller keeps its places and never stops or sweeps by it (fail closed).
 */
export function checkJobRecord(raw: unknown, name: string, own: Pick<DoorPlaces, "socket" | "markers" | "control">, boxDir: string): JobRecord | undefined {
	const np = namedPlaces(own, name);
	if (!np || !raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
	const r = raw as Partial<JobRecord>;
	const str = (x: unknown): x is string => typeof x === "string";
	if (r.name !== name || !str(r.session) || session8(r.session) !== name.slice(0, 8) || r.control !== own.control || r.markers !== np.markers || !str(r.at)) return undefined;
	if (!r.owner || !Number.isSafeInteger(r.owner.pid) || !str(r.owner.start)) return undefined;
	// Gemini review #10: an adopter is another start of the same session, never the record itself.
	if (r.adoptedBy !== undefined && (!PLACE_NAME.test(String(r.adoptedBy)) || r.adoptedBy === name || String(r.adoptedBy).slice(0, 8) !== name.slice(0, 8))) return undefined;
	/** A start of the same session: its folder's name has this record's prefix. */
	const sameSession = (startDir: string) => {
		const n = path.basename(startDir);
		return PLACE_NAME.test(n) && n.slice(0, 8) === name.slice(0, 8) && startDir === namedPlaces(own, n)?.markers;
	};
	if (!Array.isArray(r.sessionMarkers) || !r.sessionMarkers.every((m) => str(m) && sameSession(path.dirname(path.dirname(m))) && m === jobMarkerOf({ markers: path.dirname(path.dirname(m)) }))) return undefined;
	if (!Array.isArray(r.jobs)) return undefined;
	for (const j of r.jobs as unknown[]) {
		const x = j as Job;
		// Gemini review #14: the id fits the kind (jN for a box job, dN for a door job).
		if (!x || typeof x !== "object" || !str(x.id) || (x.kind !== "box" && x.kind !== "door") || !(x.kind === "box" ? /^j[1-9]\d{0,8}$/ : /^d[1-9]\d{0,8}$/).test(x.id) || !str(x.command) || !str(x.startedAt) || !str(x.runId)) return undefined;
		if (!str(x.marker) || !str(x.walkFile) || !sameSession(path.dirname(path.dirname(x.marker)))) return undefined;
		// T24 P3.2: a door job has its own derived control and no walk; a box job the session's control and its run's walk.
		if (x.kind === "door" ? !doorJobPathsOk(x) : x.control !== own.control || !jobPathsOk(x, boxDir)) return undefined;
		if (!Array.isArray(x.procs) || !x.procs.every(isProc)) return undefined;
	}
	return r as JobRecord;
}

/**
 * D8, review C1 H5, Gemini review #10: the start that adopted record name: its adoptedBy names a record that is there and
 * lists name's session marker, and following adoptedBy from there never comes back (a cycle adopts nothing, so each of its
 * records is checked as a leftover instead: fail closed).
 */
export function adopterOf(name: string, recs: ReadonlyMap<string, Pick<JobRecord, "adoptedBy" | "sessionMarkers"> | undefined>, sessionMarkerOf: (name: string) => string | undefined): string | undefined {
	const direct = (n: string) => {
		const by = recs.get(n)?.adoptedBy;
		if (by === undefined || by === n) return undefined;
		const m = sessionMarkerOf(n);
		return m !== undefined && recs.get(by)?.sessionMarkers.includes(m) ? by : undefined;
	};
	const first = direct(name);
	const seen = new Set([name]);
	for (let cur = first; cur !== undefined; cur = direct(cur)) {
		if (seen.has(cur)) return undefined;
		seen.add(cur);
	}
	return first;
}

/** A job record read back and checked (checkJobRecord); undefined when it cannot be read or is not one. */
export function readJobRecord(file: string, own: Pick<DoorPlaces, "socket" | "markers" | "control">, boxDir: string): JobRecord | undefined {
	try {
		return checkJobRecord(JSON.parse(fs.readFileSync(file, "utf8")), path.basename(file).replace(/\.jobs$/, ""), own, boxDir);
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

	/** T24 P3.2: the next id of a kind, taken now (a door job's folder is named after it before it starts). */
	reserve(kind: Job["kind"]): string {
		return kind === "box" ? `j${this.next.box++}` : `d${this.next.door++}`;
	}

	add(j: Omit<Job, "id">, reserved?: string): Job {
		const id = reserved ?? this.reserve(j.kind);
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
	viewLines(kind?: Job["kind"]): string[] {
		return this.live().filter((j) => kind === undefined || j.kind === kind).map((j) => `${j.id}  ${printable(firstLine(j.command))}  ${j.unconfirmed ? "(not checked yet)" : procsText(j.procs)}  since ${j.startedAt}`);
	}
}
