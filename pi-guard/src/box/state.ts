/**
 * Session state of the box (spec §5, §6, §14): the self-test result, box-what-follows, boxed runs by toolCallId, commands
 * that hit a wall, and the go-files that hold a boxed run until the earlier calls of its batch have finished.
 */
import fs from "node:fs";
import path from "node:path";
import type { Checkpoint } from "../checkpoint/store.ts";
import type { Env } from "../effects.ts";
import type { SimpleCommand } from "../parse.ts";
import { unitKeys } from "./related.ts";
import { type Job, JobTable } from "./jobs.ts";
import type { Stamp } from "./links.ts";
import type { Scratch } from "./scratch.ts";
import { type BoxPolicy, type BoxShell, DEFAULT_SHELL, type DenialWatch, type Wall, type Wrapped } from "./types.ts";

export interface BoxedRun {
	/** T24 (I.job): the run's marker and the control its job scans use, when jobs are on. */
	jobs?: { marker: string; control: string };
	/** T24: keep the run's marker past cleanup (it left a job). */
	keepMarker?: () => void;
	/** T24: the job this run left running. */
	job?: Job;
	/** T24 (review G1 F5.4): the scan at the call's end failed. */
	jobScan?: "failed";
	/** The command the agent wrote. */
	original: string;
	/** Its parsed commands, for the related-call keys (related.ts). */
	commands: SimpleCommand[];
	/** What input.command was set to: the backend's wrapper, after the wait prelude when the run waits. */
	wrapped: string;
	/** The first writable root, for the wall record. */
	root: string;
	/** Checkpoints taken before the run; empty when no root changed since its last one. */
	checkpoints: Checkpoint[];
	policy: BoxPolicy;
	/** Where the call's commands run (roots.ts workDirs): relative wall paths are resolved against these. */
	workDirs?: string[];
	/** The guard's env at the call, for verifying walls at the result. */
	env: Env;
	wrappedRun: Wrapped;
	/** Boxed only because an earlier boxed run may have changed the code it runs (box what follows). */
	follows: boolean;
	runId: string;
	cwd: string;
	/** Root to the checkpoint id holding its files as they were when the run was released: the overlay apply's baseline. */
	baseline: Map<string, string>;
	/** Root to the protected files its baseline checkpoint holds: restored after the run if gone (missing.ts). */
	present: Map<string, string[]>;
	/** Root to its protected paths on disk before the run, ignored ones too: a new one after the run is moved aside (links.ts). */
	onDisk: Map<string, Stamp[]>;
	/** The kernel denial watch for this run (macOS), started before the wrapper can act; stopped by wrappedRun.cleanup. */
	watch?: DenialWatch;
	/** The mark its deny rules carry (seatbelt's markOf the runId); undefined where the backend tags no record. */
	mark?: string;
	/** When the run's window starts, for matching denial records (ms since the epoch). */
	startedAt: number;
	/** Codex review 2, C9: BoxState.generation when startBox began; finishBox changes no session state of a later one. */
	generation: number;
	/** SPEC-boundary T21: how long startBox's buildPolicy took (ms); finishBox logs it on box-result. */
	policyMs?: number;
	/** Set when the release failed: the wrapper printed this and stopped before the command ran. */
	aborted?: string;
	/** The wrapper waits for its go-file (earlier calls of the batch were in flight). */
	waits?: boolean;
	/** The go-file says go: only now may the waiting wrapper start the command (SPEC-decidable V22). */
	released?: boolean;
}

export interface WallRecord {
	walls: Wall[];
	checkpointId?: string;
	root: string;
	/** The run's policy: a wall verifies only if this policy denied it. */
	policy: BoxPolicy;
}

/**
 * SPEC-boundary I.wall, V21, V33 (T22): one wall card answer. folder: a folder outside the session's repos (undo: false);
 * protected: one exact protected path in a session folder. once: in the policy of the next boxed run that starts, then
 * used up (dropped at the next agent turn if none starts); session: until the session ends or resets.
 */
export interface SessionAnswer {
	key: string;
	scope: "once" | "session";
	/** T23 P2.4: socket: one unix socket path (session only). */
	kind: "folder" | "protected" | "socket";
	path: string;
	undo: boolean;
	/** T23 P2.4: a socket answered "door per call": no allow; this program asks at its plain door each call. */
	door?: string;
}

/**
 * SPEC-boundary I.keep, I.door (T23 P2.2): a door card's session answer. builtin: one exact built-in call (ssh, git
 * fetch, ls-remote); machine: ssh to that destination for the session (V20). Never standing (Override 5).
 */
export type DoorSessionAnswer = { key: string; kind: "builtin"; argv: string[]; where?: string } | { key: string; kind: "machine"; machine: string };

const DAY_MS = 86_400_000;
/** How long a waiting wrapper polls for its go-file. */
export const WAIT_S = 60;
/** Printed by a wrapper that gave up waiting; tool_result turns it into a wall. */
export const WAITED = "pi-guard sandbox: waited for earlier calls";
/** Exit code of a wrapper that stopped before the command ran (gave up waiting, or the release failed). */
export const STOPPED_EXIT = 125;
/** The one run's give-up line: the boxed command can't know its runId, so it can't fake it. */
export const waitedMarker = (runId: string) => `${WAITED} (run ${runId})`;

const sq = (s: string) => `'${s.replace(/'/g, "'\\''")}'`;

export class BoxState {
	/** SPEC-boundary I.job (T24): the session's jobs. reset() leaves them: they end with endJobs (extensions/guard.ts). */
	readonly jobs = new JobTable();
	/** The self-test result for this session. */
	ready: Promise<boolean> = Promise.resolve(false);
	/** macOS: the scratch volume this session attached or found (scratch.ts); set before ready resolves true. */
	scratch?: Scratch;
	/** Roots the link check after a run could not fully read or clean (links.ts): never boxed again this session. */
	readonly unchecked = new Set<string>();
	/** The config said sandbox "on" at session start. Fixed for the session, so a reload cannot drop the follow rules. */
	configured = false;
	/** /guard box on|off; on at session start when the config says sandbox "on". */
	enabled = false;
	/** A boxed run happened this session: later calls that may run the code it changed are boxed or carded. */
	tainted = false;
	boxed = new Map<string, BoxedRun>();
	/** By original command text: these hit a wall, so the next identical call gets a card. */
	needsOutside = new Map<string, WallRecord>();
	/** Feedback F2, F4: units and programs of calls that hit a wall (related.ts); a later call with one gets a plain card. */
	readonly wallUnits = new Set<string>();
	readonly wallPrograms = new Set<string>();
	/** Every root a run was boxed to this session: /guard rollback offers their checkpoints. */
	boxedRoots = new Set<string>();
	/** Gated calls pi-guard let through whose result has not arrived. */
	inflight = new Set<string>();
	/** Why boxing is off this session, for the status line. */
	note?: string;
	/** The shell boxed commands run with, from the self-test. */
	shell: BoxShell = DEFAULT_SHELL;
	/** Spec 2026-12-11 warm-up: a checkpoint that missed its budget and is still being made in the background. */
	warming?: { roots: string[]; done: Promise<void>; abort: () => void };
	/** SPEC-boundary T21: the box-cost probe in progress (cost.ts); startBox aborts it first. */
	probe?: AbortController;
	/** SPEC-boundary T21: the self-test's policy, for the probe's box start; the probe never builds one. */
	probePolicy?: BoxPolicy;
	/** SPEC-boundary T21: eligible host calls since the last probe (one in PROBE_EVERY is sampled). */
	probeCount = 0;
	/** Gemini review G10: bumped by reset() and at session shutdown; a probe logs only into the session it started in. */
	generation = 0;
	private waiting = new Map<string, { before: Set<string>; release: () => Promise<void> }>();
	/** T22: session answers by key, refused keys, pending once-grants, and every granted item (for /guard keep, G23). */
	readonly answers = new Map<string, SessionAnswer>();
	readonly refusals = new Set<string>();
	private once: SessionAnswer[] = [];
	readonly used: SessionAnswer[] = [];
	/** T23 P2.2: door session answers by key (built-in exact calls and machines). */
	readonly doorAnswers = new Map<string, DoorSessionAnswer>();
	/** T23 P2.3 (I.keep): door calls run on a Once this session (plain calls and the helper), for /guard keep. */
	readonly doorOnce: { key: string; kind: "plain" | "helper"; argv: string[] }[] = [];

	/** A door card's session answer (one per key). */
	doorAnswer(a: DoorSessionAnswer): void {
		if (!this.doorAnswers.has(a.key)) this.doorAnswers.set(a.key, a);
	}

	/** The machines answered for this session. */
	machines(): string[] {
		return [...this.doorAnswers.values()].flatMap((a) => (a.kind === "machine" ? [a.machine] : []));
	}

	/**
	 * A card's yes: a session answer holds from now on; a once answer waits for the next boxed run (takeOnce). One answer
	 * per key: batch siblings awaiting the same card apply it once (Gemini review of P1.3, finding 11), so one "once" gives
	 * one run.
	 */
	answer(a: SessionAnswer): void {
		if (this.answers.has(a.key) || (a.scope === "once" && this.once.some((x) => x.key === a.key))) return;
		if (a.scope === "session") this.answers.set(a.key, a);
		else this.once.push(a);
		this.used.push(a);
	}

	/** A card's no: holds for the session. */
	refuse(key: string): void {
		this.refusals.add(key);
	}

	refused(key: string): boolean {
		return this.refusals.has(key);
	}

	/** The pending once-grants, handed to the run that starts now (never matched on command text, V20, G6). */
	takeOnce(): SessionAnswer[] {
		const out = this.once;
		this.once = [];
		return out;
	}

	/** The once-grants of a run that could not start, back in front of the queue: no run used them (finding 11). */
	untakeOnce(grants: SessionAnswer[]): void {
		this.once = [...grants, ...this.once];
	}

	/** A new agent turn: once-grants no run used are dropped (Open question 15). */
	dropOnce(): void {
		this.once = [];
	}

	/** The session-answered folders, for buildBoundary. */
	folders(): { path: string; undo: boolean; from: "session" }[] {
		return [...this.answers.values()].filter((a) => a.kind === "folder").map((a) => ({ path: a.path, undo: a.undo, from: "session" as const }));
	}

	/** T23 P2.4 (V20): the sockets answered "session" (a door-per-call answer adds no allow). */
	sockets(): string[] {
		return [...this.answers.values()].filter((a) => a.kind === "socket" && a.door === undefined).map((a) => a.path);
	}

	/** The session-answered exact protected paths. */
	exact(): string[] {
		return [...this.answers.values()].filter((a) => a.kind === "protected").map((a) => a.path);
	}

	reset(): void {
		this.generation++;
		this.answers.clear();
		this.doorAnswers.clear();
		this.doorOnce.length = 0;
		this.refusals.clear();
		this.once = [];
		this.used.length = 0;
		this.warming?.abort();
		this.warming = undefined;
		this.probe?.abort();
		this.probe = undefined;
		this.probePolicy = undefined;
		this.probeCount = 0;
		this.ready = Promise.resolve(false);
		this.scratch = undefined;
		this.unchecked.clear();
		this.configured = false;
		this.enabled = false;
		this.tainted = false;
		// Runs of the last session keep their files (a bwrap run dir may still be in use); the session-start sweep removes old ones.
		for (const run of this.boxed.values()) run.watch?.stop();
		this.boxed.clear();
		this.needsOutside.clear();
		this.wallUnits.clear();
		this.wallPrograms.clear();
		this.boxedRoots.clear();
		this.inflight.clear();
		this.waiting.clear();
		this.note = undefined;
		this.shell = DEFAULT_SHELL;
	}

	/** Why commands are related to an earlier walled call (a unit or a program it shares), or undefined. */
	related(commands: SimpleCommand[] | undefined): string | undefined {
		if (!commands?.length) return undefined;
		if (unitKeys(commands).some((k) => this.wallUnits.has(k))) return "part of it hit a wall in the sandbox before";
		const p = commands.find((c) => this.wallPrograms.has(c.program))?.program;
		return p ? `${p} hit a wall in the sandbox before` : undefined;
	}

	/** Runs release once every id in before has finished. */
	waitFor(id: string, before: Set<string>, release: () => Promise<void>): void {
		this.waiting.set(id, { before, release });
	}

	/** id finished (its result arrived, or pi ended it unrun): release the runs that waited only on it. */
	async finished(id: string): Promise<void> {
		this.inflight.delete(id);
		// A run that ended while still waiting (aborted) must not be released later.
		this.waiting.delete(id);
		const due: (() => Promise<void>)[] = [];
		for (const [rid, w] of this.waiting) {
			w.before.delete(id);
			if (w.before.size === 0) {
				this.waiting.delete(rid);
				due.push(w.release);
			}
		}
		await Promise.all(due.map((r) => r()));
	}

	/** A new turn: nothing of the last batch is still running. Waits left over belong to runs that never started. */
	newTurn(): void {
		this.inflight.clear();
		this.waiting.clear();
	}
}

export const goFile = (dir: string, runId: string) => path.join(dir, `${runId}.go`);

/** Writes the go-file whole (rename), so the polling wrapper never reads half of it. "go" lets the run start; anything else aborts it with that text. */
export function writeGo(file: string, text: string): void {
	fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
	const tmp = `${file}.tmp`;
	fs.writeFileSync(tmp, text, { mode: 0o600 });
	fs.renameSync(tmp, file);
}

/**
 * Bash that waits, outside the box and with no network, for the go-file: up to seconds, polling every 0.1 s. "go" falls
 * through to the wrapper that follows; any other text is printed and the command stops; no file in time stops it too.
 */
export function waitPrelude(go: string, seconds = WAIT_S, marker = WAITED): string {
	const g = sq(go);
	const n = Math.max(1, Math.round(seconds * 10));
	return `__pi_guard_i=0; while [ ! -e ${g} ]; do __pi_guard_i=$((__pi_guard_i+1)); if [ "$__pi_guard_i" -gt ${n} ]; then echo ${sq(marker)} >&2; exit ${STOPPED_EXIT}; fi; sleep 0.1; done; if [ "$(cat ${g})" != go ]; then cat ${g} >&2; echo >&2; exit ${STOPPED_EXIT}; fi\n`;
}

/** Removes box dir entries (profiles, go-files, run dirs) older than maxAgeMs: what aborted runs left behind. */
export function sweepBox(dir: string, now = Date.now(), maxAgeMs = DAY_MS): void {
	let names: string[] = [];
	try {
		names = fs.readdirSync(dir);
	} catch {
		return;
	}
	for (const name of names) {
		const p = path.join(dir, name);
		// A walk a dead session left: finishPendingWalks owns it (links.ts), however old.
		if (name.endsWith(".walk")) continue;
		try {
			if (now - fs.lstatSync(p).mtimeMs <= maxAgeMs) continue;
			fs.rmSync(p, { recursive: true, force: true });
		} catch {
			// A run dir with read-only parts: make it writable, then try once more.
			try {
				makeWritable(p);
				fs.rmSync(p, { recursive: true, force: true });
			} catch {}
		}
	}
}

function makeWritable(p: string): void {
	const s = fs.lstatSync(p);
	if (!s.isDirectory()) return;
	fs.chmodSync(p, 0o700);
	for (const n of fs.readdirSync(p)) makeWritable(path.join(p, n));
}