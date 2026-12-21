/**
 * The box flow between pi's tool_call and tool_result (spec §5, §6, §7, §14): decide whether a call runs boxed, take
 * the checkpoint, wrap the command, and at the result apply the overlay, read the walls and record them.
 */
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { Decision, Prepared } from "../decide.ts";
import { protectedRel } from "../code-bearing.ts";
import { type Env, physical, within } from "../effects.ts";
import type { BoxResultEntry } from "../log.ts";
import { type BoundaryShadow, cardsFor, observedCrossings, predictedCrossings, sessionFolders, unattributedSetuid } from "../boundary.ts";
import { parseCommand } from "../parse.ts";
import { withStoreLock } from "../checkpoint/lock.ts";
import { type Checkpoint, type CheckpointStore, hashRoot, type SnapResult } from "../checkpoint/store.ts";
import { boxable, cardedAfterBox, followsBox, hostOnly, outsideReason } from "./boxable.ts";
import { BOX_CACHES, type BashRoute, bashRoute } from "../route.ts";
import { closeWalk, pendingWalk, settleOrStuck, type Stamp, type Walk, walkRoots } from "./links.ts";
import { protectedPresent, restoreMissing } from "./missing.ts";
import { applyOverlay } from "./overlay.ts";
import { buildPolicy, forgetSecretScan, forgetSecretScansUnder } from "./policy.ts";
import { workDirs } from "./roots.ts";
import { type BoxedRun, type BoxState, type WallRecord, goFile, STOPPED_EXIT, WAIT_S, waitedMarker, waitPrelude, writeGo } from "./state.ts";
import type { BoxBackend, BoxPolicy, DenialRecord, Wall } from "./types.ts";
import { denialEvidence, logWalls, networkDenied, recordedOf, verifiedTargets, wallTarget } from "./walls.ts";
import { markOf, RECORD_SETTLE_MS, wallDenial } from "./seatbelt.ts";
import { relatedKeys } from "./related.ts";
import { type DoorPlaces, jobMarkerOf, markerOf } from "../door/places.ts";
import { doorJobPathsOk, type Job, type JobProc, type JobRun, jobLine, jobPathsOk, presentMarkers, scanJobs } from "./jobs.ts";

export interface BoxDeps {
	backend: BoxBackend | undefined;
	store: CheckpointStore;
	/** The checkpoint store's base dir: the store lock lives there. */
	lockBase: string;
	/** Per-run files: go-files here, profiles and run dirs from the backend. */
	boxDir: string;
	state: BoxState;
	/** How long a checkpoint that missed its budget may go on in the background (default WARM_CAP_MS). */
	warmCapMs?: number;
	/**
	 * SPEC-boundary I.door (T23, Seatbelt only): the session's door, when its relay is ready. startBox creates the run's
	 * marker and lets the run reach the socket; the marker goes with the run's files.
	 */
	door?: () => { places: Pick<DoorPlaces, "socket" | "markers" | "shims">; waitMs: number } | undefined;
	/**
	 * SPEC-boundary I.job (T24, D1, Seatbelt only): the session's job places while jobs are on. startBox makes the session
	 * marker once and the run's marker for every run (also with no door), and the profile lets the run write both.
	 */
	jobs?: () => { places: Pick<DoorPlaces, "markers" | "control"> } | undefined;
	/** T24 (D2): runs the compiled guard-door's host modes (scan, stop); without it no job is looked for. */
	jobRun?: JobRun;
	/** T24 (D6, D9): this pi by pid and kernel start time, written into every pending walk (a later session leaves it alone). */
	owner?: () => { pid: number; start: string } | undefined;
	/** SPEC-decidable I.shadow (T21): the session's seen set for the boundary shadow, read and replaced by finishBox. Log only. */
	boundary?: { seen(): ReadonlySet<string>; next(seen: Set<string>): void };
}

/** Spec 2026-12-11 warm-up §D4: open-design (14k files) needed about 12 s. */
export const WARM_CAP_MS = 60_000;
/** Warm-ups in progress in this process: pi exiting kills their git (spec §D5). One listener per module, not per load. */
const warmUps = new Set<AbortController>();
process.once("exit", () => {
	for (const ac of warmUps) ac.abort();
});
const warmingWhy = (roots: string[]) => `checkpoint still being made in the background for ${roots.join(", ")}; try again shortly`;

/** What the box does with a decided bash call: run it boxed, show a card although a rule allowed it, or nothing. */
export type BoxPlan = { kind: "box"; follows: boolean } | { kind: "card"; why: string } | undefined;

/** What bashRoute needs beyond the box state: the backend, the UI, and /guard off. */
export interface RouteCtx {
	backend: string | undefined;
	hasUI: boolean;
	paused: boolean;
	/** T23 (D5): the programs a ready door serves this session; none on Linux, with doors off, paused or with the box off. */
	doors?: ReadonlySet<string>;
}

/**
 * SPEC-boundary V34 (T22): the call's route (src/route.ts bashRoute); approved: its card was answered yes; unwalled: the
 * route it would take but for an earlier wall.
 */
export function routeOf(d: Decision, prep: Prepared, state: BoxState, env: Env, cwd: string, rc: RouteCtx, approved = false, unwalled = false): BashRoute {
	if (prep.command === undefined) return "legacy";
	const walled = !unwalled && (state.needsOutside.has(prep.command) || state.related(prep.parsed?.commands) !== undefined);
	return bashRoute({ decision: d.decision, stage: d.stage, forcedAsk: !!d.forcedAsk, hasUI: rc.hasUI, approved, outside: outsideReason(d, prep, env, cwd, rc.doors), walled, backend: rc.backend, paused: rc.paused, configured: state.configured, enabled: state.enabled, job: !!d.job });
}

/** rc: without it (callers that predate T22) only the aeb7e07 route is planned. */
export function planBox(d: Decision, prep: Prepared, state: BoxState, env: Env, cwd: string, rc?: RouteCtx): BoxPlan {
	if (prep.command === undefined) return undefined;
	// follows stays what the aeb7e07 route would have said, so the log tells a call boxed for what an earlier run changed.
	if (rc && routeOf(d, prep, state, env, cwd, rc) === "box") return { kind: "box", follows: d.decision === "allow" && state.tainted && followsBox(d, prep, env) };
	// Gemini review of P1.2, finding 1 (V34): an allowed call the box route takes but for an earlier wall, its own or a
	// related one's, gets the card; the legacy body below would run a read-only one on the host with none.
	if (rc && d.decision === "allow" && routeOf(d, prep, state, env, cwd, rc, false, true) === "box") {
		const why = state.needsOutside.has(prep.command) ? "it hit a wall in the sandbox before" : state.related(prep.parsed?.commands);
		if (why) return { kind: "card", why };
	}
	if (d.decision === "ask") {
		const v = boxable(d, prep, { env, cwd, enabled: state.enabled, needsOutside: (c) => state.needsOutside.has(c) || state.related(prep.parsed?.commands) !== undefined });
		return v.ok ? { kind: "box", follows: false } : undefined;
	}
	if (d.decision !== "allow" || !state.tainted) return undefined;
	if (state.needsOutside.has(prep.command)) return { kind: "card", why: "it hit a wall in the sandbox before" };
	if (cardedAfterBox(d, prep, env)) return { kind: "card", why: "it may run project code that an earlier sandboxed run changed" };
	if (!followsBox(d, prep, env)) return undefined;
	// Feedback F2, F4: a call that cannot work in the box, or is related to an earlier walled one, would hit a wall.
	const why = hostOnly(prep) ?? state.related(prep.parsed?.commands);
	return why ? { kind: "card", why } : { kind: "box", follows: true };
}

/** Spec §13: a call that hit a wall may run in the box again (wall card) when it would be boxed but for the wall. */
export function reboxable(d: Decision, prep: Prepared, state: BoxState, env: Env, cwd: string, rc?: RouteCtx): boolean {
	if (prep.command === undefined) return false;
	// The wall card re-boxes a call the box route takes, but for the wall (walled is what the card itself answers).
	if (rc && routeOf(d, prep, state, env, cwd, rc, false, true) === "box") return true;
	if (d.decision === "ask") return boxable(d, prep, { env, cwd, enabled: state.enabled, needsOutside: () => false }).ok;
	return d.decision === "allow" && state.enabled && state.tainted && !cardedAfterBox(d, prep, env) && followsBox(d, prep, env);
}

type Fail = { ok: false; why: string };
const fail = (why: string): Fail => ({ ok: false, why });
const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

type Snap = { ok: true; checkpoints: Checkpoint[]; baseline: Map<string, string>; present: Map<string, string[]>; onDisk: Map<string, Stamp[]> } | Fail;

/**
 * Spec §7: a checkpoint of every root, and each root's newest checkpoint as the run's baseline, with the protected
 * files it holds and every protected path on disk (for settle() after the run). Fails closed.
 */
/** T22: a folder a wall card answered may not exist yet (mkdir -p refused there): it is walked once it does. */
const answeredOrPresent = (r: string, undo: readonly string[]) => undo.includes(r) || fs.lstatSync(r, { throwIfNoEntry: false }) !== undefined;

async function checkpoint(deps: BoxDeps, roots: string[], label: string, signal?: AbortSignal, all: string[] = roots): Promise<Snap> {
	const walk = all.filter((r) => answeredOrPresent(r, roots));
	// A read-only box (no roots) has nothing to undo. T22 (G7): a writable folder with no undo is still walked.
	if (!roots.length) {
		const disk = walkRoots(walk, [], { unlock: false });
		if (disk.unreadable.length) return fail(`folders pi-guard cannot read: ${disk.unreadable.join(", ")}`);
		return { ok: true, checkpoints: [], baseline: new Map(), present: new Map(), onDisk: disk.protectedPaths };
	}
	// The store lock is one for all roots: any checkpoint would wait for the warm-up. T22 (Open question 11): every
	// allowed writing call is boxed now, so it waits for the warm-up up to the cap, then fails closed to a card.
	const busy = deps.state.warming;
	if (busy) {
		// Linux keeps the aeb7e07 route: a call during the warm-up fails at once (Gemini review of P1.2, finding 11).
		if (deps.backend?.name !== "seatbelt") return fail(warmingWhy(busy.roots));
		// Gemini review of P1.2, finding 8: the wait ends on Esc, and a session that started meanwhile gets no checkpoint.
		const generation = deps.state.generation;
		let timer: ReturnType<typeof setTimeout> | undefined;
		let stop = () => {};
		const capped = new Promise<void>((r) => {
			timer = setTimeout(r, deps.warmCapMs ?? WARM_CAP_MS);
			stop = () => r();
			signal?.addEventListener("abort", stop, { once: true });
		});
		await Promise.race([busy.done, capped]);
		clearTimeout(timer);
		signal?.removeEventListener("abort", stop);
		if (signal?.aborted) return fail("stopped while a checkpoint was being made in the background");
		if (deps.state.generation !== generation) return fail("a new session started while a checkpoint was being made in the background");
		if (deps.state.warming) return fail(warmingWhy(deps.state.warming.roots));
	}
	const ac = new AbortController();
	let abandoned = false;
	let decide!: (s: Snap | "too-slow") => void;
	const decided = new Promise<Snap | "too-slow">((r) => (decide = r));
	// Spec 2026-12-11 warm-up §D1: this function stays the lock holder until the snapshot ends, also after the caller
	// gave up at the budget, so no git runs on the store without the lock. The budget covers the snapshot only, as before.
	const job = withStoreLock(deps.lockBase, ["store"], async (): Promise<void> => {
		const budget = setTimeout(() => {
			abandoned = true;
			decide("too-slow");
		}, deps.store.budgetMs);
		// Read when the commit is made: from then on the call waits for it (review 23: no commit made for a call that got a card
		// carries the call's own label).
		const labelNow = () => {
			clearTimeout(budget);
			return abandoned ? `warm-up: ${label}` : label;
		};
		const snap = await deps.store.snapshot(roots, labelNow, { budgetMs: Number.POSITIVE_INFINITY, signal: ac.signal });
		clearTimeout(budget);
		if (abandoned) return;
		decide(await baselineOf(deps, roots, snap, walk));
	})
		.catch((e: unknown) => decide(fail(message(e))))
		.finally(() => decide(fail("the checkpoint ended without a result")));
	const first = await decided;
	if (first !== "too-slow") return first;
	const cap = setTimeout(() => ac.abort(), deps.warmCapMs ?? WARM_CAP_MS);
	cap.unref?.();
	warmUps.add(ac);
	const warming: NonNullable<BoxState["warming"]> = {
		roots,
		abort: () => ac.abort(),
		done: job.then(() => {
			clearTimeout(cap);
			warmUps.delete(ac);
			if (deps.state.warming === warming) deps.state.warming = undefined;
		}),
	};
	deps.state.warming = warming;
	return fail(`checkpoint too-slow: the first checkpoint of ${roots.join(", ")} is still being made in the background; the next call should fit`);
}

/** The run's baseline from a finished snapshot, under the store lock. */
async function baselineOf(deps: BoxDeps, roots: string[], snap: SnapResult, walk: string[]): Promise<Snap> {
	if (!snap.ok) return fail(`checkpoint ${snap.why}${snap.detail ? ` (${snap.detail})` : ""}`);
	if (snap.nested.length) return fail(`nested git repos a rollback cannot restore: ${snap.nested.join(", ")}`);
	// Their files are not in the checkpoint, so the check after the run could not tell the run's changes from them.
	if (snap.unreadable.length) return fail(`folders the checkpoint cannot read: ${snap.unreadable.join(", ")}`);
	const baseline = new Map<string, string>();
	const present = new Map<string, string[]>();
	for (const r of roots) {
		const id = snap.checkpoints.find((c) => c.root === r)?.id ?? (await deps.store.list(r))[0]?.id;
		if (!id) return fail(`no checkpoint holds ${r}`);
		baseline.set(r, id);
		present.set(r, await protectedPresent(deps.store, r, id));
	}
	// Every protected path on disk now, ignored ones too: one that is there after the run and not now is moved aside.
	const disk = walkRoots(walk, [], { unlock: false });
	if (disk.unreadable.length) return fail(`folders pi-guard cannot read: ${disk.unreadable.join(", ")}`);
	return { ok: true, checkpoints: snap.checkpoints, baseline, present, onDisk: disk.protectedPaths };
}

/** Where a link out of the run's roots must not lead: every place the box writes outside them, and the scratch volume. */
function walkPlaces(policy: BoxPolicy): string[] {
	const inRoot = (w: string) => policy.roots.some((r) => w === r || w.startsWith(`${r}/`));
	return [...policy.writable.filter((w) => !inRoot(w)), ...(policy.scratch ? [policy.scratch.mount] : [])];
}

const walkFile = (boxDir: string, runId: string) => path.join(boxDir, `${runId}.walk`);

/** The run's settle record: its links to check and, once its checkpoint exists, its files to restore and its paths before. */
function walkOf(run: BoxedRun): Walk {
	const restore = [...run.baseline].map(([root, id]) => ({ root, id, rels: run.present.get(root) ?? [] }));
	const before = [...run.onDisk].map(([root, rels]) => ({ root, rels }));
	return { roots: run.policy.roots.filter((r) => answeredOrPresent(r, run.policy.checkpointRoots)), places: walkPlaces(run.policy), restore, before, allowExact: run.policy.allowExact };
}

/** Records (or updates) the run's settle record on disk, for the next session start if pi dies before the run ends. */
function recordWalk(deps: BoxDeps, run: BoxedRun): void {
	const owner = deps.owner?.();
	pendingWalk(deps.boxDir, run.runId, { ...walkOf(run), ...(owner ? { owner } : {}) });
}

/**
 * Spec 2026-12-10 §7, §9: links the run left in its roots that lead to a place the box writes outside them are removed,
 * then protected files the baseline held and the root lost are restored. A root the walk could not fully read, or that
 * kept a link or lost a file that could not be put back, stays out of the box (fail closed): for this session, and for
 * later ones through the walk's record, which then stays.
 */
async function afterRun(run: BoxedRun, deps: BoxDeps): Promise<{ walls: Wall[]; stuckRoots: string[] }> {
	const r = await settleOrStuck(walkOf(run), { restore: (root, id, rels) => restoreMissing(deps.store, root, id, rels), aside: path.join(deps.boxDir, `${run.runId}.planted`) });
	for (const root of r.stuckRoots) deps.state.unchecked.add(root);
	return { walls: r.walls.map((text): Wall => ({ kind: "other", text })), stuckRoots: r.stuckRoots };
}

/**
 * SPEC-boundary I.job (T24, D6): after the run's walk, one scan of the run's marker. Processes it flags are a job this
 * call started (a lifetime form, or a program that daemonized itself): the job keeps the run's marker and its pending walk
 * until it ends. Review G1 F5.4: a scan that fails warns and lists the run as an unconfirmed job, marker and walk kept,
 * so the next check decides; a session-marker hit is never put on this run.
 */
async function scanRun(deps: BoxDeps, run: BoxedRun, warn: (m: string) => void): Promise<void> {
	if (!run.jobs || !deps.jobRun || run.job) return;
	let procs: JobProc[] | undefined;
	try {
		procs = (await scanJobs(deps.jobRun, run.jobs.control, [run.jobs.marker])).get(run.jobs.marker) ?? [];
	} catch (e) {
		run.jobScan = "failed";
		warn(`pi-guard: could not check whether the call left a job running in the sandbox (${message(e)}); it is checked again after the next call`);
	}
	// Review C1 H6: a session reset during the scan: the new session's table takes nothing from the old one's run.
	if (deps.state.generation !== run.generation) return;
	if (procs && !procs.length) return;
	run.keepMarker?.();
	run.job = deps.state.jobs.add({ kind: "box", runId: run.runId, command: run.original, startedAt: new Date().toISOString(), marker: run.jobs.marker, control: run.jobs.control, procs: procs ?? [], walkFile: walkFile(deps.boxDir, run.runId), ...(procs ? {} : { unconfirmed: true as const }) });
}

/**
 * SPEC-boundary I.job (T24, D6, review G1 F5.3): a call that ends without a tool_result (Esc) is scanned too, before its
 * files go, so a job it forked is listed and stopped with the session.
 */
export async function abortBox(deps: BoxDeps, run: BoxedRun, warn: (m: string) => void): Promise<Job | undefined> {
	try {
		// Review C1 M8: the run's walk, as at a tool_result (the scan after it, G1 F5.1); with no job it closes now, never
		// left for a later start that skips a walk whose owner (this pi) still runs.
		const a = run.wrappedRun.mode === "in-place" && run.policy.scratch && deps.state.generation === run.generation ? await afterRun(run, deps) : undefined;
		if (a?.walls.length) warn(`pi-guard: after the stopped call: ${describeWalls(a.walls)}`);
		await scanRun(deps, run, warn);
		if (a && !run.job) closeWalk(walkFile(deps.boxDir, run.runId), a.stuckRoots);
	} finally {
		run.wrappedRun.cleanup();
	}
	return run.job;
}

/** The session marker this session's box jobs may write, when jobs are on. */
const sessionMarkerOf = (deps: BoxDeps) => {
	const j = deps.backend?.name === "seatbelt" ? deps.jobs?.() : undefined;
	return j ? jobMarkerOf(j.places) : undefined;
};

/**
 * SPEC-boundary I.job (T24, D7): the check after every tool_result while a job runs. One scan of the session marker and
 * every live job's marker; a job none of whose processes is flagged has ended (its marker and walk go). Each job's walk
 * runs again over its roots as a window (review G1 F5.2): paths an approved edit, write or exact grant wrote in the window
 * (written) may change, and after the check the walk's stamps are taken again from disk. Walls are what the walks did.
 * A scan that fails ends nothing and checks again next time (failed).
 */
/** Gemini review #9: during a job's check, the paths written in its window join its exact allows; after it, its own stay. */
export const jobWindowAllow = (base: readonly string[], written: readonly string[]) => ({ during: [...new Set([...base, ...written])], after: [...base] });

/** starting (Gemini review #1): a door job's first process has not exited, so it may not be in its sandbox yet. */
export async function checkJobs(deps: BoxDeps, o: { written?: readonly string[]; warn?: (m: string) => void; sessions?: readonly string[]; starting?: (j: Job) => boolean } = {}): Promise<{ ended: Job[]; walls: Wall[]; failed?: true }> {
	const live = deps.state.jobs.live().filter((j) => j.kind === "box");
	// T24 P3.2 (review G1 F6.6): door jobs are scanned each alone with its own control; they have no walk.
	const doors = deps.state.jobs.live().filter((j) => j.kind === "door");
	if ((!live.length && !doors.length) || !deps.jobRun) return { ended: [], walls: [] };
	const found = new Map<string, JobProc[]>();
	let failed = false;
	// Gemini review #6: each scan in its own try; a failure is the whole check's, after every other scan ran.
	for (const j of doors) {
		try {
			const ms = presentMarkers([j.marker]);
			const procs = ms.length ? ((await scanJobs(deps.jobRun, j.control, ms)).get(j.marker) ?? []) : [];
			// Gemini review #1: not yet confirmed, its first process still there: it may not have entered its sandbox yet.
			if (!procs.length && j.unconfirmed && o.starting?.(j)) continue;
			found.set(j.marker, procs);
		} catch (e) {
			if (!failed) o.warn?.(`pi-guard: could not check the door job ${j.id} (${message(e)}); checked again after the next call`);
			failed = true;
		}
	}
	try {
		for (const control of new Set(live.map((j) => j.control))) {
			const session = o.sessions ?? [sessionMarkerOf(deps)].filter((m): m is string => m !== undefined);
			// guard-door names each pid once, by the first marker that flags it: the jobs' own markers first, the session's last.
			// A job marker that is gone is left out (one missing marker makes guard-door scan nothing).
			const mine = live.filter((j) => j.control === control);
			const markers = presentMarkers(mine.map((j) => j.marker), session);
			const hits = markers.length ? await scanJobs(deps.jobRun, control, markers) : new Map<string, JobProc[]>();
			for (const [m, procs] of hits) found.set(m, procs);
			// A job whose marker is gone can only be found by a session marker: ended once none flags anything.
			const sessionHits = session.flatMap((m) => hits.get(m) ?? []);
			for (const j of mine) if (!hits.has(j.marker)) found.set(j.marker, sessionHits.length ? j.procs : []);
		}
	} catch (e) {
		o.warn?.(`pi-guard: could not check the sandbox's jobs (${message(e)}); checked again after the next call`);
		failed = true;
	}
	// Review C1 H7: a failed scan ends no job, and every job's walk still runs (the checks after a call never wait on a scan).
	const ended = failed ? [] : deps.state.jobs.update(found);
	const walls: Wall[] = [];
	for (const j of [...deps.state.jobs.live().filter((x) => x.kind === "box"), ...ended]) {
		const r = await settleJob(deps, j, o.written ?? []);
		walls.push(...r.walls);
		if (ended.includes(j)) {
			// Review C1 H3: only a job's own derived walk and marker folder (a job that names any other path leaves them be).
			if (!jobPathsOk(j, deps.boxDir)) continue;
			closeWalk(j.walkFile, r.stuckRoots);
			fs.rmSync(path.dirname(j.marker), { recursive: true, force: true });
		}
	}
	// A door job that ended: its own derived folder goes (marker, control, profile).
	for (const j of ended) if (j.kind === "door" && doorJobPathsOk(j)) fs.rmSync(path.dirname(j.marker), { recursive: true, force: true });
	return { ended, walls, ...(failed ? { failed: true as const } : {}) };
}

/** One job's walk over its window: settle, then stamp its roots again (review G1 F5.2). A walk record that is gone is skipped. */
async function settleJob(deps: BoxDeps, j: Job, written: readonly string[]): Promise<{ walls: Wall[]; stuckRoots: string[] }> {
	let w: Walk;
	try {
		w = JSON.parse(fs.readFileSync(j.walkFile, "utf8")) as Walk;
	} catch {
		return { walls: [], stuckRoots: [] };
	}
	const allow = jobWindowAllow(w.allowExact ?? [], written);
	w.allowExact = allow.during;
	const r = await settleOrStuck(w, { restore: (root, id, rels) => restoreMissing(deps.store, root, id, rels), aside: path.join(deps.boxDir, `${j.runId}.planted`) });
	for (const root of r.stuckRoots) deps.state.unchecked.add(root);
	if (!r.stuckRoots.length) {
		try {
			const now = walkRoots(w.roots, w.places).protectedPaths;
			w.before = [...now].map(([root, rels]) => ({ root, rels }));
			w.allowExact = allow.after;
			pendingWalk(deps.boxDir, j.runId, w);
		} catch {}
	}
	return { walls: r.walls.map((text): Wall => ({ kind: "other", text: `job ${j.id}: ${text}` })), stuckRoots: r.stuckRoots };
}

/**
 * A relative path in the output, against the dir the command ran in (trial 01a2637e: `cd collie && git merge` must not
 * report collie's files under the folder pi started in). With several dirs, the first where the path exists, else the first where its parent does.
 */
function wallPath(run: BoxedRun, rel: string): string {
	const dirs = run.workDirs?.length ? run.workDirs : [run.cwd];
	const at = (d: string) => path.resolve(d, rel);
	return at(dirs.find((d) => fs.existsSync(at(d))) ?? dirs.find((d) => fs.existsSync(path.dirname(at(d)))) ?? dirs[0]);
}

/** A probe file the relay or the job scan checks: made 0400 in a 0700 folder; one already there is kept (the session marker). */
function makeProbe(file: string): void {
	fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
	try {
		fs.writeFileSync(file, "", { mode: 0o400, flag: "wx" });
	} catch (e) {
		if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
		const st = fs.lstatSync(file);
		if (!st.isFile()) throw new Error(`${file} is not a file`);
	}
}

/** A run id: one path component starting with a word char (the door relay checks that shape, src/door/places.ts RUN_ID). */
export const runIdOf = (toolCallId: string) => `${toolCallId.replace(/[^\w.-]/g, "_").replace(/^[.-]/, "_").slice(0, 64)}-${randomBytes(4).toString("hex")}`;

/**
 * Wraps the command for the box. With no earlier call of the batch in flight, the checkpoint is taken now, and a failure
 * returns ok false (the caller shows the card). Otherwise the wrapper waits for its go-file, written when the earlier
 * calls have finished, after the checkpoint; a checkpoint that fails then aborts the run (spec §14, same-batch ordering).
 */
export async function startBox(
	deps: BoxDeps,
	a: { d: Decision; command: string; cwd: string; env: Env; toolCallId: string; follows: boolean; allowExact?: string[]; roots: string[]; checkpointRoots?: string[]; signal?: AbortSignal },
): Promise<{ ok: true; run: BoxedRun } | Fail> {
	const { backend, state } = deps;
	const generation = state.generation;
	if (!backend) return fail("no sandbox on this system");
	// SPEC-boundary T21: a box-cost probe gives way at once, so this call never shares the disk or the store lock with it.
	state.probe?.abort();
	if (!state.enabled) return fail("the sandbox is off for this session");
	if (!(await state.ready)) return fail("the sandbox self-test failed");
	// Seatbelt stops the move trick only with the run's scratch on its own volume (spec 2026-12-10 §5): no volume, no box.
	const s = state.scratch;
	if (backend.name === "seatbelt" && !s) return fail("the sandbox's scratch volume is not attached");
	if (s && fs.statSync(s.writable, { throwIfNoEntry: false })?.dev !== s.dev) return fail(`the sandbox's scratch volume is gone (${s.mount})`);
	const p0 = performance.now();
	// T23 P2.4 (V20): on Seatbelt the sockets answered for the session; buildPolicy re-checks each. Codex P2.4 #4: only
	// while a door is ready (doors off, a relay that died, a door still starting: the f432068 route, no socket allow).
	const sockets = backend.name === "seatbelt" && deps.door?.() ? state.sockets() : [];
	const policy = buildPolicy(a.env, { caches: BOX_CACHES, allowExact: [...new Set(a.allowExact ?? [])], processEnv: process.env, roots: a.roots, ...(a.checkpointRoots ? { checkpointRoots: a.checkpointRoots } : {}), scratch: s, ...(sockets.length ? { sockets } : {}) });
	// SPEC-boundary T21: the policy's cost is measured here, where a boxed call pays it anyway; never by the probe.
	const policyMs = Math.round(performance.now() - p0);
	// Without a shell that uses TMPDIR, a heredoc's temp file goes in the cwd (macOS bash 3.2): a card where that is not writable.
	const cwdWritable = policy.roots.some((r) => within(physical(a.cwd) ?? a.cwd, r));
	if (!state.shell.heredoc && !cwdWritable && a.command.includes("<<"))
		return fail(`no shell here runs a heredoc in the sandbox outside a repo (${state.shell.path} puts its temp file in the cwd); install a newer bash with: brew install bash`);
	const unchecked = policy.roots.find((r) => state.unchecked.has(r));
	if (unchecked) return fail(`an earlier sandboxed run left ${unchecked} in a state the sandbox could not check`);
	const before = new Set([...state.inflight].filter((id) => id !== a.toolCallId));
	const runId = runIdOf(a.toolCallId);
	let snap: Snap | undefined;
	if (before.size === 0) {
		snap = await checkpoint(deps, policy.checkpointRoots, a.command, a.signal, policy.roots);
		if (!snap.ok) return snap;
	}
	for (const r of policy.checkpointRoots) state.boxedRoots.add(r);
	// T23 (I.door): the run's marker exists before the run (a missing one reads as denied: the relay refuses, fail closed).
	// T24 (I.job, D1): with jobs on, the run's marker and the session's job marker, door or not. Both probes are 0400 (review
	// G1 F7, measured: the box's write fails with EACCES, the scan still flags it); the box can neither remove nor grow them.
	const door = backend.name === "seatbelt" ? deps.door?.() : undefined;
	const jobs = backend.name === "seatbelt" ? deps.jobs?.() : undefined;
	let markerDir: string | undefined;
	if (door || jobs) {
		try {
			const marker = markerOf((door ?? jobs)!.places, runId);
			markerDir = path.dirname(marker);
			makeProbe(marker);
			if (jobs) {
				const session = jobMarkerOf(jobs.places);
				makeProbe(session);
				policy.jobs = { marker, session, markerRoot: path.dirname(jobs.places.markers) };
			}
			if (door) policy.door = { socket: door.places.socket, marker, markerRoot: path.dirname(door.places.markers), shims: door.places.shims, waitMs: door.waitMs };
		} catch {
			// No marker, no door and no job marker for this run: the client is refused at the relay; the run itself goes on.
			if (markerDir) fs.rmSync(markerDir, { recursive: true, force: true });
			markerDir = undefined;
			delete policy.jobs;
		}
	}
	let keepMarker = false;
	const dropMarker = () => !keepMarker && markerDir && fs.rmSync(markerDir, { recursive: true, force: true });
	// T24 (D5 (3), review G1 F2.3): a call decided as a job runs only with its markers, so it is found, listed and stopped.
	// Jobs off since the decision, or a marker that could not be made: the run fails (never a job nobody can see).
	if (a.d.job !== undefined && !policy.jobs) {
		dropMarker();
		return fail("this call would leave a job running, and the sandbox cannot track jobs right now; run it in the foreground, without & or nohup");
	}
	let w: BoxedRun["wrappedRun"];
	try {
		w = backend.wrap(a.command, a.cwd, policy, { shell: state.shell.path, runId });
	} catch (e) {
		dropMarker();
		return fail(`the sandbox could not wrap the command: ${message(e)}`);
	}
	const go = goFile(deps.boxDir, runId);
	// Spec §14: watch the kernel's denial records from before the wrapper can act. No watch: the walls get no evidence.
	const startedAt = Date.now();
	const watch = w.mode === "in-place" && backend.watch ? await backend.watch().catch(() => undefined) : undefined;
	const wrappedRun = {
		...w,
		cleanup: () => (watch?.stop(), w.cleanup(), fs.rmSync(go, { force: true }), fs.rmSync(`${go}.tmp`, { force: true }), dropMarker()),
	};
	const run: BoxedRun = {
		original: a.command,
		commands: a.d.parsed?.commands ?? [],
		wrapped: before.size ? waitPrelude(go, WAIT_S, waitedMarker(runId)) + w.command : w.command,
		root: policy.roots[0] ?? a.env.root,
		checkpoints: snap?.ok ? snap.checkpoints : [],
		policy,
		env: a.env,
		wrappedRun,
		follows: a.follows,
		runId,
		...(backend.name === "seatbelt" ? { mark: markOf(runId) } : {}),
		cwd: a.cwd,
		workDirs: workDirs(a.env, a.d.parsed?.commands),
		baseline: snap?.ok ? snap.baseline : new Map(),
		present: snap?.ok ? snap.present : new Map(),
		onDisk: snap?.ok ? snap.onDisk : new Map(),
		watch,
		startedAt,
		generation,
		policyMs,
		...(before.size ? { waits: true } : {}),
		...(policy.jobs && jobs ? { jobs: { marker: policy.jobs.marker, control: jobs.places.control }, keepMarker: () => (keepMarker = true) } : {}),
	};
	if (before.size) {
		state.waitFor(a.toolCallId, before, async () => {
			const s = await checkpoint(deps, policy.checkpointRoots, a.command, undefined, policy.roots);
			try {
				if (s.ok) {
					run.checkpoints = s.checkpoints;
					run.baseline = s.baseline;
					run.present = s.present;
					run.onDisk = s.onDisk;
					if (policy.scratch && w.mode === "in-place") recordWalk(deps, run);
					writeGo(go, "go");
					run.released = true;
				} else {
					run.aborted = `pi-guard sandbox: ${s.why}; the command did not run`;
					writeGo(go, run.aborted);
				}
			} catch (e) {
				// No go-file: the wrapper gives up after its wait and the run hits a wall.
				run.aborted ??= `pi-guard sandbox: could not release the run (${message(e)})`;
			}
		});
	}
	// Before the command runs: if pi dies before finishBox, the next session start finishes this walk (links.ts).
	if (policy.scratch && w.mode === "in-place") recordWalk(deps, run);
	return { ok: true, run };
}

/** The innermost run root in which a write wall hit a protected file. */
function protectedRoot(run: BoxedRun, walls: Wall[]): string | undefined {
	const roots = [...run.policy.roots].sort((a, b) => b.length - a.length);
	for (const w of walls) {
		if (w.kind !== "path" || w.op === "read") continue;
		const root = roots.find((r) => within(w.path, r));
		if (root && protectedRel(path.relative(root, w.path))) return root;
	}
	return undefined;
}

/** SPEC-decidable V22: what the agent reads when its boxed command never started (fresh gate on resubmit). */
export function notRunLine(why: string): string {
	const reason = why.replace(/^pi-guard sandbox: /, "").replace(/; the command did not run$/, "");
	return `pi-guard sandbox: the command did not run (${reason}); nothing was kept. If it is still needed, run it again: pi-guard checks it from the start.`;
}

/** With protectedHit, the run may have stopped halfway (trial 01a2637e: a git merge left the tree half-merged). */
export function blockedLine(walls: Wall[], o: { protectedHit?: boolean; checkpointId?: string } = {}): string {
	const line = `pi-guard sandbox blocked: ${describeWalls(walls)}. If this is needed, run the same command again, or the part that failed, and pi-guard will ask the user.`;
	if (!o.protectedHit) return line;
	const partial = " The command may have changed other files before it stopped";
	const checkpoint = o.checkpointId ? `; checkpoint ${o.checkpointId.slice(0, 8)} holds the state before it (/guard rollback).` : ".";
	return line + partial + checkpoint;
}

export function describeWalls(walls: Wall[]): string {
	return [...new Set(walls.map((w) => (w.kind === "network" ? "network access" : w.kind === "path" ? `${w.op} ${w.path}` : w.text)))].join("; ");
}

/** The bash tool's exit code: structuredContent.exit_code, else its "Command exited with code N" status line. */
function exitCodeOf(event: { structuredContent?: unknown }, output: string): number | undefined {
	const code = (event.structuredContent as { exit_code?: unknown } | undefined)?.exit_code;
	if (typeof code === "number") return code;
	const m = /Command exited with code (\d+)\s*$/.exec(output);
	return m ? Number(m[1]) : output ? 0 : undefined;
}

function textOf(content: unknown): string {
	if (!Array.isArray(content)) return typeof content === "string" ? content : "";
	return content.map((b) => (b && typeof b === "object" && (b as { type?: string }).type === "text" ? String((b as { text?: string }).text ?? "") : "")).join("\n");
}

/** At most this much of a saved full output is read for walls: its head and its tail, half each. */
const FULL_OUTPUT_MAX = 16 * 1024 * 1024;

/** The first and last bytes of file, max in all, or undefined when it can't be read. */
function readCapped(file: string, max: number): string | undefined {
	let fd: number | undefined;
	try {
		fd = fs.openSync(file, "r");
		const size = fs.fstatSync(fd).size;
		if (size <= max) return fs.readFileSync(fd, "utf8");
		const half = Math.floor(max / 2);
		const head = Buffer.alloc(half);
		const tail = Buffer.alloc(max - half);
		fs.readSync(fd, head, 0, half, 0);
		fs.readSync(fd, tail, 0, tail.length, size - tail.length);
		return `${head.toString("utf8")}\n${tail.toString("utf8")}`;
	} catch {
		return undefined;
	} finally {
		if (fd !== undefined) fs.closeSync(fd);
	}
}

/**
 * The run's output beyond what the model sees: pi's bash tool truncates the text to its last lines, but keeps the
 * output in structuredContent.output (up to 1 MB, head and tail) and the whole of it in full_output_path when cut.
 */
function fullOutputOf(event: { structuredContent?: unknown }): string | undefined {
	const sc = event.structuredContent as { output?: unknown; full_output_path?: unknown } | undefined;
	const saved = typeof sc?.full_output_path === "string" ? readCapped(sc.full_output_path, FULL_OUTPUT_MAX) : undefined;
	return saved ?? (typeof sc?.output === "string" ? sc.output : undefined);
}

/**
 * Spec §6, §14 at tool_result: check the wrapper ran as set, restore the original command, apply the overlay under the
 * store and root lock, collect walls (output, held changes, conflicts), record them, clean up and return the log entry.
 * Every "other" wall from the apply also gets a warning: those changes did not land.
 */
/**
 * SPEC-decidable I.shadow (T21): the boundary shadow of a boxed run, from its kernel records and the programs of the
 * agent's command. Log only: undefined when it cannot be computed, and it changes no wall, card or result.
 */
function observedBoundary(deps: BoxDeps, run: BoxedRun, command: string, recorded: BoxResultEntry["recorded"] & {}, failed: boolean, current: boolean): BoundaryShadow | undefined {
	try {
		// Gemini review G9: the commands and live worktrees the call's own check found, not parsed and walked again.
		const commands = run.commands.length ? run.commands : parseCommand(command, run.cwd, run.env).commands;
		const programs = commands.map((c) => path.basename(c.program));
		const crossings = observedCrossings(recorded, programs, sessionFolders(run.env, run.env.roots), run.env);
		const r = cardsFor(crossings, deps.boundary?.seen() ?? new Set(), new Set(), failed);
		// Gemini review 2, G2-3: after a session reset the new session's shadow is not this run's to change.
		if (current) deps.boundary?.next(r.seen);
		const unattributed = unattributedSetuid(recorded);
		return { confidence: "observed", crossings, cards: r.cards, ...(unattributed ? { unattributed } : {}) };
	} catch {
		return undefined;
	}
}

/**
 * Codex review 2, C16: the boundary shadow of a boxed run whose kernel watch failed (it did not start, or its records
 * could not be collected): predicted from the agent's command, marked predicted-fallback. Log only, like the above.
 */
function fallbackBoundary(deps: BoxDeps, run: BoxedRun, failed: boolean, current: boolean): BoundaryShadow | undefined {
	try {
		const crossings = predictedCrossings(parseCommand(run.original, run.cwd, run.env), sessionFolders(run.env, run.env.roots), run.env);
		const r = cardsFor(crossings, deps.boundary?.seen() ?? new Set(), new Set(), failed);
		if (current) deps.boundary?.next(r.seen);
		return { confidence: "predicted-fallback", crossings, cards: r.cards };
	} catch {
		return undefined;
	}
}

/** A boxed run's walls, for recordWall: the next identical call, or a related one, gets the aeb7e07 route and card. */
export interface PendingWall {
	command: string;
	rec: WallRecord;
	units: string[];
	programs: string[];
	env: Env;
	partial?: { protectedHit?: boolean; checkpointId?: string };
}

/**
 * Records a boxed run's walls in the session (spec §6, feedback F2, F4), with walls the caller handled itself left out.
 * A wall the old wall card can grant in the box keeps that card: a plain card would offer to run it unboxed instead.
 */
export function recordWall(state: BoxState, w: PendingWall, walls: Wall[] = w.rec.walls): void {
	if (!walls.length) return;
	const rec = { ...w.rec, walls };
	state.needsOutside.set(w.command, rec);
	if (!verifiedTargets(rec, w.env)) for (const k of w.units) state.wallUnits.add(k);
	for (const p of w.programs) state.wallPrograms.add(p);
}

const policyMsOf = (run: BoxedRun) => (run.policyMs === undefined ? {} : { policyMs: run.policyMs });

/** finishBox, then (T24, D6) the job line and the job fields of the log entry when the run left a job. */
export async function finishBox(
	deps: BoxDeps,
	toolCallId: string,
	run: BoxedRun,
	event: { input: Record<string, unknown>; content: unknown; structuredContent?: unknown },
	warn: (m: string) => void,
): Promise<Awaited<ReturnType<typeof finishRun>> & { job?: Job }> {
	const r = await finishRun(deps, toolCallId, run, event, warn);
	if (run.jobScan) r.entry.jobScan = run.jobScan;
	if (!run.job) return r;
	r.entry.job = run.job.id;
	const base = r.content ?? (Array.isArray(event.content) ? event.content : []);
	const text = textOf(base);
	const sep = text && !text.endsWith("\n") ? "\n" : "";
	return { ...r, content: [...base, { type: "text", text: sep + jobLine(run.job) }], job: run.job };
}

async function finishRun(
	deps: BoxDeps,
	toolCallId: string,
	run: BoxedRun,
	event: { input: Record<string, unknown>; content: unknown; structuredContent?: unknown },
	warn: (m: string) => void,
): Promise<{ content?: unknown[]; entry: BoxResultEntry; notRun?: string; stale?: true; wall?: PendingWall; recorded?: DenialRecord[]; failed?: boolean; output?: string }> {
	const { state, backend } = deps;
	// Codex review 2, C9: after a session reset (or shutdown) during one of the awaits below, the run's walls change no
	// state of the new session, and its entry is not appended (stale).
	const current = () => state.generation === run.generation;
	const tampered = event.input.command !== run.wrapped;
	if (tampered) warn("pi-guard: the sandboxed command was replaced before it ran (another extension's tool_call hook?). It may have run outside the sandbox.");
	event.input.command = run.original;
	const output = textOf(event.content);
	const held: Wall[] = [];
	const conflicts: string[] = [];
	const walls: Wall[] = [];
	/** Why the command itself never ran: the wrapper stopped before it (SPEC-decidable V22). */
	let notRun: string | undefined;
	try {
		// Every in-place run with a scratch volume is walked, whatever its output says: a run could print another run's
		// "waited" marker to look as if it never ran (review 9). First: the check below opens folders the run locked.
		if (run.wrappedRun.mode === "in-place" && run.policy.scratch) {
			const a = await afterRun(run, deps);
			held.push(...a.walls);
			// T24 (D6, review G1 F5.1): the scan comes after the walk and before the walk record closes; a run that left a
			// job keeps its record (the job's walk) until the job ends.
			await scanRun(deps, run, warn);
			if (!run.job) closeWalk(walkFile(deps.boxDir, run.runId), a.stuckRoots);
		} else await scanRun(deps, run, warn);
		if (run.aborted) notRun = run.aborted;
		else if (output.includes(waitedMarker(run.runId)) && exitCodeOf(event, output) === STOPPED_EXIT) notRun = "waited for earlier calls";
		// Stopped (Esc) while it waited: with no go-file the wrapper cannot have started the command.
		else if (run.waits && !run.released) notRun = "stopped before the sandbox released it";
		if (notRun !== undefined) {
			// SPEC-decidable V22: the command never ran. That is no wall: nothing is recorded against the command, so the
			// agent's retry is gated afresh, and the caller keeps nothing the call's card granted (V21).
			walls.push(...held);
			const notLanded = held.filter((w) => w.kind === "other");
			if (notLanded.length) warn(`pi-guard: some sandboxed changes were not applied: ${describeWalls(notLanded)}`);
			const sep = output && !output.endsWith("\n") ? "\n" : "";
			const content = [...(Array.isArray(event.content) ? event.content : []), { type: "text", text: sep + notRunLine(notRun) }];
			return { content, entry: { type: "box-result", toolCallId, walls, held, conflicts, tampered, notRun: notRun.replace(/^pi-guard sandbox: /, ""), ...policyMsOf(run) }, notRun, ...(current() ? {} : { stale: true as const }) };
		}
		if (run.wrappedRun.mode === "overlay") {
			for (const ov of run.wrappedRun.overlay ?? []) {
				try {
					const r = await withStoreLock(deps.lockBase, ["store", hashRoot(ov.root)], async () => {
						const id = run.baseline.get(ov.root);
						if (!id) throw new Error("no baseline checkpoint");
						return applyOverlay(ov, run.policy, await deps.store.filesAt(ov.root, id));
					});
					// applyOverlay found these in the upper dir: the kernel's own record of the writes.
					held.push(...r.held.map((w): Wall => (w.kind === "path" ? { ...w, evidence: "overlay" } : w)));
					conflicts.push(...r.conflicts);
					for (const p of r.applied) forgetSecretScan(p);
				} catch (e) {
					held.push({ kind: "other", text: `could not apply the sandbox's changes to ${ov.root}: ${message(e)}` });
				}
			}
		} else {
			// A secret file the run made must reach the next policy's hidden list: the run could write only its roots and
			// its writable places, so only scans there are read again.
			forgetSecretScansUnder([...run.policy.roots, ...run.policy.writable, ...run.policy.allowExact.map((p) => path.dirname(p))]);
		}
		// Walls are read from the full output and the visible text together, so the same wall may be read twice.
		const full = fullOutputOf(event);
		const read = (backend?.walls(full === undefined ? output : `${full}\n${output}`, run.policy) ?? []).map((w) => (w.kind === "path" && !path.isAbsolute(w.path) ? { ...w, path: wallPath(run, w.path) } : w));
		let seen = [...new Map(read.map((w) => [JSON.stringify(w), w])).values()];
		// Spec §14: a wall read from output text may become a wall card only when the sandbox log recorded it (macOS).
		const candidates = run.watch ? seen.flatMap((w) => (w.kind === "path" && wallTarget(w, run.policy, run.env) ? [w.path] : [])) : [];
		// A failed run may have hit the network wall with output no pattern knows: the log's network-outbound records tell.
		// A run that exited 0 with no candidate is not held for the log's last records.
		const failed = exitCodeOf(event, output) !== 0;
		// An EPERM line naming no path is read from the log even when the run exited 0: herdr's refused socket under a pipe.
		const unknown = seen.some((w) => w.kind === "other" && w.unknown);
		// T21: a watched run is always collected, for the log; only a run whose walls need the log waits the full settle
		// time, and only then do the walls read it, write and network records only (refused reads, execs, Mach lookups never).
		const needLog = candidates.length > 0 || failed || unknown;
		let watchFailed = !!deps.backend?.watch && !run.watch;
		const all = run.watch
			? await run.watch.collect(needLog ? undefined : RECORD_SETTLE_MS).catch(() => {
					watchFailed = true;
					return [];
				})
			: [];
		const denials = needLog ? all.filter(wallDenial) : [];
		const end = Date.now();
		run.watch?.stop();
		// Gemini review 2, G2-5: a failed collect recorded nothing; [] would read as a watch that saw no denial.
		const recorded = run.watch && !watchFailed ? recordedOf(all, run.startedAt, end, run.mark) : undefined;
		const evidenced = new Set(candidates.length ? denialEvidence(denials, candidates, run.startedAt, end, run.mark) : []);
		for (const [i, w] of seen.entries()) if (w.kind === "path" && evidenced.has(w.path)) seen[i] = { ...w, evidence: "sandbox-log" };
		if (failed && !seen.some((w) => w.kind === "network") && networkDenied(denials, run.startedAt, end)) seen.push({ kind: "network" });
		// With a log, it replaces the unknown lines: what it recorded, or nothing (a line that only quoted the words).
		if (unknown && run.watch) {
			const known = seen.filter((w) => !(w.kind === "other" && w.unknown));
			seen = [...new Map([...known, ...logWalls(denials, run.startedAt, end)].map((w) => [JSON.stringify(w), w])).values()];
		}
		// SPEC-boundary V32, V38 (T22; plan Task 13 test 9, G8): a failed run's refused exec or Mach lookup that the kernel
		// tagged with this run's mark is a wall the agent is told, and its retry takes the aeb7e07 route. Never on an exit-0
		// run (a benign Mach denial of cargo or bun), never an unattributed setuid record (another process may have made it).
		if (failed && recorded && deps.backend?.name === "seatbelt")
			for (const r of recorded) if (r.attributed && (r.op.startsWith("process-exec") || r.op === "mach-lookup")) seen.push({ kind: "other", text: `${r.op} ${r.target} (sandbox log)` });
		const conflictWalls: Wall[] = conflicts.map((c) => ({ kind: "other", text: `changed outside the sandbox during the run, not applied: ${c}` }));
		walls.push(...seen, ...held, ...conflictWalls);
		const notLanded = [...held, ...conflictWalls].filter((w) => w.kind === "other");
		if (notLanded.length) warn(`pi-guard: some sandboxed changes were not applied: ${describeWalls(notLanded)}`);
		let content: unknown[] | undefined;
		let pending: PendingWall | undefined;
		if (walls.length) {
			// pi joins text blocks with nothing between them.
			const sep = output && !output.endsWith("\n") ? "\n" : "";
			const hitRoot = protectedRoot(run, walls);
			const partial = hitRoot && { protectedHit: true, checkpointId: run.checkpoints.find((c) => c.root === hitRoot)?.id ?? run.baseline.get(hitRoot) };
			content = [...(Array.isArray(event.content) ? event.content : []), { type: "text", text: sep + blockedLine(walls, partial || undefined) }];
			// SPEC-boundary I.wall (main-thread decision 2 on the Gemini review of P1.2): on Seatbelt a refused read in a run
			// that exited 0 is reported, never a wall the next call must answer (a boxed git status reading hidden *.pem).
			const reported = deps.backend?.name === "seatbelt" && !failed && walls.every((w) => w.kind === "path" && w.op === "read");
			if (current() && !reported) {
				// The checkpoint before the run: a new one, or the root's newest when nothing changed since. T22 (G10): the
				// caller records it (recordWall) after any card at the result, so a grantable write wall it answered is left out.
				const rec = { walls, checkpointId: run.checkpoints[0]?.id ?? run.baseline.get(run.root), root: run.root, policy: run.policy };
				const keys = relatedKeys(walls, run.commands, denials, run.startedAt, end, run.policy.roots);
				pending = { command: run.original, rec, units: keys.units, programs: keys.programs, env: run.env, partial: partial || undefined };
			}
		}
		// Codex review 2, C16: a failed watch observed nothing; its shadow is predicted instead, and says so.
		const boundary = watchFailed ? fallbackBoundary(deps, run, failed, current()) : recorded && observedBoundary(deps, run, String(event.input.command), recorded, failed, current());
		return { content, entry: { type: "box-result", toolCallId, walls, held, conflicts, tampered, ...policyMsOf(run), ...(recorded ? { recorded } : {}), ...(run.watch?.truncated ? { recordsTruncated: true as const } : {}), ...(boundary ? { boundary } : {}) }, ...(notRun ? { notRun } : {}), ...(current() ? {} : { stale: true as const }), ...(pending ? { wall: pending } : {}), ...(recorded ? { recorded } : {}), failed, output };
	} finally {
		run.wrappedRun.cleanup();
		// A reset cleared the map; a newer run may hold this id now.
		if (state.boxed.get(toolCallId) === run) state.boxed.delete(toolCallId);
	}
}