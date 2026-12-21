/**
 * pi-guard: gate bash/edit/write with parsed rules, persistent sound approvals,
 * a trace monitor and Jev with rich context. See ../README.md.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { Component, TuiMouseEvent, TuiMouseEventResult } from "@earendil-works/pi-tui";
import { analyse, type ClassifyFn, type Decision, DEFAULT_THRESHOLDS, decide, decidePaused, GATED_TOOLS, type Owed, owedOf, prepare, type Thresholds } from "../src/decide.ts";
import { buildRequest, type Request } from "../src/request.ts";
import { lifecycleOf } from "../src/route.ts";
import { type Env, inProject, onlySetsDir, pathDirsOf, physical, scratchRoots, tagsOf, withPathCache, within, worktreesOf } from "../src/effects.ts";
import { hasBinaryPatch, pushSummary, readGitDiff, readGitInfo, reviewTarget } from "../src/git-review.ts";
import { observationOf, TraceMonitor } from "../src/monitor.ts";
import { defaultWhat, type OfferPlan, planOffers, type Where } from "../src/offers.ts";
import { describe, matches, parseRule, type Rule, tildePath } from "../src/rules.ts";
import { ADMIT_READS_SETTINGS, type AdmitEntry, admitList, admittedBy, admitTool, type ToolIdentity, toolSource } from "../src/admit.ts";
import { commitKeeps, type Keep } from "../src/keep.ts";
import { type Boundary, type BoundaryShadow, buildBoundary, cardsFor, KEEP, fileCrossings, predictedCrossings, sessionFolders } from "../src/boundary.ts";
import { answerEntries, answerEntry, type BoundaryEntry, type DoorEntry, type BoxCostEntry, type BoxResultEntry, type WallCardEntry, type WallCardRecord, LOG_TYPE, type LogEntry, logEntries, logEntry, retryId, type Route, runEndEntry, statsText, type UserChoice, userChoice } from "../src/log.ts";
import { boxable } from "../src/box/boxable.ts";
import { type ParseResult, parseCommand, resolveIn, resolveToolPath, type SimpleCommand } from "../src/parse.ts";
import {
	describeScript,
	hashScript,
	inspectScriptEntry,
	type PendingMutation,
	prepareScriptSave,
	scriptContains,
	type ScriptEntry,
	type ScriptScope,
	type Sha256Digest,
	shortHash,
} from "../src/scripts.ts";
import { inlineBlockHint, inlineResultTip, isInlineCodeCall, SCRIPT_GUIDELINE, SuggestionTracker } from "../src/suggest.ts";
import { originOwnerOf, untrustedSource } from "../src/provenance.ts";
import { gitControlPaths } from "../src/code-bearing.ts";
import { buildPolicy, configuredHidden, configuredHiddenDirs, containsNever, fixedHidden, forgetSecretScan, neverListEntry, personOnly, piCodePaths, resetSecretScans } from "../src/box/policy.ts";
import { filterReaderOutput, grepHits, type HiddenLists, NO_MATCH, READER_TOOLS, type ReaderTool, readerRefusal, readerRoot, readRefusal, unresolvedRefusal } from "../src/readers.ts";
import { gitPreflight } from "../src/box/git-preflight.ts";
import { runRoots } from "../src/box/roots.ts";
import { abortBox, blockedLine, type BoxDeps, checkJobs, describeWalls, finishBox, type PendingWall, planBox, reboxable, recordWall, type RouteCtx, routeOf, startBox } from "../src/box/run.ts";
import { adopterOf, type Job, jobGroups, type JobProc, type JobRun, jobLine, jobRunOf, type Leftover, ownPathsOk, scanGroups, stopGroups, type NamedPlaces, namedPlaces, ownerAlive, presentMarkers, procsText, readJobRecord, scanJobs, startOf, stopJobs, writeJobRecord } from "../src/box/jobs.ts";
import { ownerFile, pidAlive, sweepStale } from "../src/door/sweep.ts";
import { measureBoxCost, PROBE_EVERY } from "../src/box/cost.ts";
import { pickBackend } from "../src/box/select.ts";
import { BoxState, sweepBox, type WallRecord } from "../src/box/state.ts";
import { answerKinds, type CardAsk, replayable, stillAsked, ungrantable, verifiedTargets, type WallAsk, wallAsk, wallKey, type WallSocketOpts, type WallTarget } from "../src/box/walls.ts";
import { replayableSocket, type SocketAsk, socketDialer, socketDoorOnly, socketKey } from "../src/box/sockets.ts";
import { builtinDoorFamily, refusedDoorProgram } from "../src/door/programs.ts";
import { finishPendingWalks } from "../src/box/links.ts";
import { restoreMissing } from "../src/box/missing.ts";
import { ensureScratch, type Scratch } from "../src/box/scratch.ts";
import { type DenialRecord, type Wall, type BoxBackend, type BoxPolicy, type BoxShell, DEFAULT_SHELL } from "../src/box/types.ts";
import { CheckpointStore } from "../src/checkpoint/store.ts";
import { randomBytes } from "node:crypto";
import { buildDoor, type Built } from "../src/door/build.ts";
import { doorJobDir, doorPlaces, type DoorPlaces, jobLogOf, jobMarkerOf, jobRecordOf, SUN_PATH_MAX } from "../src/door/places.ts";
import { type DoorAnswer, type DoorCard, type DoorOut, type DoorRecord, type DoorRequest, DoorServer, type HelperRun, type RelayProc, resolveOnHost, SHIM_PROGRAMS } from "../src/door/server.ts";
import { boxCanWrite, type DoorCtx, HELPER_PROGRAMS } from "../src/door/verdict.ts";
import { type BuiltinCtx, readGitConfig, replayableDoorAnswer } from "../src/door/builtin.ts";
import { doorAnswerEntries, type DoorAnswerEntry, type DoorAnswerWhat, type JobEntry, type JobsEndEntry } from "../src/log.ts";
import { crossingKey } from "../src/boundary.ts";
import { q as shellQuote } from "../src/box/seatbelt.ts";

/** Session entries that change the monitor's state (clears, vouches); replayed on session_start. */
const STATE_TYPE = "pi-guard-state";
/** I.keep: nothing is standing before /guard keep exists (T22), so the boundary shadow counts every first use. */
const NO_STANDING: ReadonlySet<string> = new Set();
type StateEntry = { clear: "secret" } | { vouch: string } | { egress: string };

/** A tool result pi-guard blocked: the call never ran. */
const blockedText = (t: string) => t.startsWith("pi-guard:") || t.startsWith("■ blocked by pi-guard");
/** SPEC-boundary V35: what grep, find and ls may not show, read per call (credential env vars can change). */
const readerLists = (e: Env): HiddenLists => ({ fixed: fixedHidden(e), configured: configuredHidden(e), configuredDirs: configuredHiddenDirs(e) });
import { folderScope, folderTrustRefusal, trustedDir, trustedFile, TrustedDirs, type TrustedDir } from "../src/trusted-dirs.ts";
import { RuleStore, type Scope } from "../src/store.ts";
import {
	type AskResult,
	AskState,
	allowTag,
	askScreen,
	boundaryLines,
	boundaryPrompt,
	printable,
	doorCardModel,
	buildAskModel,
	type Counters,
	type Defer,
	KeyGuard,
	keyName,
	OffState,
	offScreen,
	type RulesAction,
	RulesState,
	ruleText,
	rulesRows,
	rulesScreen,
	scriptPickerRows,
	type Screen,
	statusText,
	type ThemeLike,
	buildWallModel,
	type WallChoice,
	WallState,
	wallScreen,
	withTag,
} from "../src/ui.ts";
import { admitLines, admitListLines, admitUnknownLine, buildFolderCard, buildSocketCard, type FolderCardModel, FolderCardState, type FolderChoice, folderCardScreen, type KeepItem, keepLines, SocketCardState, type SocketCardModel, type SocketChoice, socketCardScreen } from "../src/ui.ts";

const DEFAULT_MODEL = process.env.PI_GUARD_MODEL ?? "openrouter/~typesafe/jev-latest";

function textOf(content: unknown): string {
	if (typeof content === "string") return content;
	if (!Array.isArray(content)) return "";
	return content.map((b) => (b && typeof b === "object" && (b as { type?: string }).type === "text" ? String((b as { text?: string }).text ?? "") : "")).join("\n");
}

function recentUserMessages(ctx: ExtensionContext, n = 3): string[] {
	const out: string[] = [];
	try {
		const branch = ctx.sessionManager.getBranch();
		for (let i = branch.length - 1; i >= 0 && out.length < n; i--) {
			const e = branch[i] as { type?: string; message?: { role?: string; content?: unknown } };
			if (e.type !== "message" || e.message?.role !== "user") continue;
			const t = textOf(e.message.content).trim();
			if (t) out.unshift(t);
		}
	} catch {
		// Context is best effort.
	}
	return out;
}

function readText(p: string): string | undefined {
	try {
		return fs.readFileSync(p, "utf8");
	} catch {
		return undefined;
	}
}

/** What gate() learned about a call, for its log entry. */
interface GateLog {
	d?: Decision;
	user?: UserChoice;
	askMs?: number;
	error?: string;
	box?: LogEntry["box"];
	verifiedScriptPaths?: string[];
	/** The saved rules the decision read, for the units' roles. */
	rules?: Rule[];
	cardText?: string;
	route?: Route;
	/** SPEC-decidable V21: what the card's answer keeps, written only once the call has run (tool_result). */
	keeps?: Keep[];
	boxNot?: string;
	request?: Request;
	/** Computed once on the whole request before any route; never changed after (SPEC-decidable V19). */
	owed?: Owed;
}

/** The key guard's time source. Tests pass fake ones. */
interface KeyClock {
	now: () => number;
	defer?: Defer;
}

/** What makes a card wait for quiet: its clock and whether the view on screen reads a key. Any other key starts the wait again. */
interface Guarded extends KeyClock {
	reads: (k: string) => boolean;
}

/** Screen state that takes mouse input: the hovered region key and a click handler. */
interface Pointer<T> {
	hover?: string;
	click(id: string, clickCount: number): T | undefined;
}

/**
 * Show a pure render + key handler as a ctx.ui.custom component, caching the screen per width.
 * In fullscreen mode, a left click on a region runs the same path as its key; moves update the hover.
 * With a clock, keys and clicks count only after KEY_GUARD_MS of quiet from the first render, and again each time it
 * gains focus (pi stacks dialogs, so a card can resurface when the one above it closes). A key also
 * waits KEY_SETTLE_MS and is dropped with its neighbours when it is part of a burst or a paste. A key
 * that guarded.reads turns down never reaches onKey and starts the wait again.
 */
function show<T>(ctx: ExtensionContext, render: (width: number, theme: ThemeLike) => Screen, onKey: (k: string) => T | undefined, pointer: Pointer<T>, guarded?: Guarded, close?: { timeoutMs?: number; signal?: AbortSignal; onTimeout: T; onAbort: T }): Promise<T> {
	return ctx.ui.custom<T>((tui, theme, _kb, done) => {
		const guard = guarded ? new KeyGuard(guarded.now, guarded.defer) : undefined;
		// T22 (P2-card-timing): ctx.ui.custom takes no timeout or signal, so the card closes itself on either.
		let timer: ReturnType<typeof setTimeout> | undefined;
		// Gemini review of P1.3, finding 10: done runs once; a signal that aborted before the card was built closes it
		// at once, not after the timeout; dispose clears the timer and the listener.
		let settled = false;
		const aborted = () => finish(close?.onAbort);
		const release = () => {
			clearTimeout(timer);
			close?.signal?.removeEventListener("abort", aborted);
		};
		if (close?.timeoutMs !== undefined) timer = setTimeout(() => finish(close.onTimeout), close.timeoutMs);
		close?.signal?.addEventListener("abort", aborted, { once: true });
		if (close?.signal?.aborted) queueMicrotask(aborted);
		let focused = false;
		let cache: { width: number; screen: Screen } | undefined;
		const screen = (width: number) => {
			if (cache?.width !== width) cache = { width, screen: render(width, theme) };
			return cache.screen;
		};
		const finish = (r: T | undefined) => {
			cache = undefined;
			if (settled) return;
			if (r === undefined) return tui.requestRender();
			settled = true;
			guard?.drop();
			release();
			done(r);
		};
		return {
			get focused() {
				return focused;
			},
			set focused(v: boolean) {
				if (v && !focused) guard?.refocused();
				else if (!v) guard?.drop();
				focused = v;
			},
			render: (width: number) => {
				guard?.shown();
				return screen(width).lines;
			},
			invalidate() {
				cache = undefined;
			},
			handleInput(data: string) {
				const k = keyName(data);
				const act = () => finish(onKey(k));
				if (guard && guarded) guard.key(data, act, guarded.reads(k));
				else act();
			},
			/** pi calls this when it removes the card, also on a path that skips done and the focus change. */
			dispose() {
				guard?.drop();
				// Removed with no answer: a card with a close answer settles as stopped (nothing granted); its timer goes either way.
				if (close && !settled) finish(close.onAbort);
				settled = true;
				release();
			},
			handleMouse(ev: TuiMouseEvent): TuiMouseEventResult | undefined {
				const hit = screen(ev.width).regions.find((r) => r.row === ev.y && ev.x >= r.x0 && ev.x < r.x1);
				if (ev.type === "move") {
					if (pointer.hover !== hit?.key) {
						pointer.hover = hit?.key;
						cache = undefined;
						tui.requestRender();
					}
					return hit ? { handled: true, render: false } : undefined;
				}
				if (!hit || ev.button !== "left") return undefined;
				if (ev.type === "click" && (guard?.accept() ?? true)) finish(pointer.click(hit.key, ev.clickCount ?? 1));
				// Consume press/release too, so the click is ours and no text selection starts.
				return { handled: true, render: false };
			},
		};
	});
}

export interface GuardOptions {
	/** Home dir for the global store, user config and protected paths. Tests pass a temp dir (os.homedir() ignores HOME on macOS). */
	home?: string;
	/** Clock for the cards' key guard, in ms. Tests pass a fake one. */
	now?: () => number;
	/** Timer for the key guard's settle time. Tests pass a fake one. */
	defer?: Defer;
	/** The OS sandbox backend. Default: Seatbelt on macOS, bubblewrap on Linux, when available. Tests pass a fake one. */
	box?: BoxBackend;
	/** The checkpoint store. Default: ~/.pi/agent/pi-guard/checkpoints under home. */
	checkpoints?: CheckpointStore;
	/** The Seatbelt box's scratch volume. Default: ensureScratch with the image under ~/.pi/agent/pi-guard, mounted at ~/.pi-guard-scratch. */
	scratch?: () => Promise<Scratch>;
	/** SPEC-boundary I.wall (T22): how long a wall card waits for an answer before it closes as waiting. Default 120 s. */
	cardTimeoutMs?: number;
	/** SPEC-boundary T21: runs the box-cost probe's wrapped `true`. Default: bash. Tests pass a fake one. */
	boxCostRun?: (cmd: string, signal: AbortSignal) => Promise<{ code: number | null; timedOut?: boolean }>;
	/**
	 * T23 (I.door): the door's parts. build: the door binary (default buildDoor); spawnRelay and helper: the relay process
	 * and the process-list helper (tests pass fakes); off: no doors at all (the f432068 route).
	 */
	/** T24 (I.job): runs guard-door's host modes for jobs (default: the built binary through jobRunOf). Tests pass a fake. */
	jobRun?: (binary: string) => JobRun;
	door?: { build?: (places: DoorPlaces) => Promise<Built>; spawnRelay?: (binary: string, args: string[]) => RelayProc; helper?: (cwd: string, signal: AbortSignal) => Promise<HelperRun>; program?: (program: string, args: string[], cwd: string, signal: AbortSignal, out: DoorOut, onStart: () => void, env?: Record<string, string>, reap?: boolean) => Promise<number>; off?: boolean; penv?: NodeJS.ProcessEnv };
}

export default function (pi: ExtensionAPI) {
	createGuard(pi);
}

export function createGuard(pi: ExtensionAPI, opts: GuardOptions = {}) {
	const home = opts.home ?? os.homedir();
	const keyClock: KeyClock = { now: opts.now ?? (() => performance.now()), defer: opts.defer };
	const folders = new TrustedDirs(path.join(home, ".pi", "agent", "pi-guard", "trusted-dirs"));
	let lastPath: string | undefined;
	const CONFIG_FILE = path.join(home, ".pi", "agent", "pi-guard.json");
	let store: RuleStore | undefined;
	let monitor: TraceMonitor | undefined;
	let env: Env | undefined;
	const counters: Counters = { auto: 0, asking: 0, blocked: 0 };
	/** Set by /guard off until /guard on or the next session. Never saved. */
	let paused = false;
	/** Why each call was allowed, by toolCallId, for the transcript tag. */
	const tags = new Map<string, string>();
	/** Redraw hooks of tool rows, so a tag set after the first render shows at once. */
	const redraw = new Map<string, () => void>();
	/** Calls that were let through, so only their results count as read. */
	const ran = new Set<string>();
	/** In-flight mutating tool calls that could race script checksum verification (V4). */
	const pendingMutations = new Map<string, PendingMutation>();
	/** SPEC-decidable I.shadow / I.learn: the last card answer per call (retryId) this session; a cancel is no answer (V28). */
	const answered = new Map<string, "approved" | "refused">();
	/** Paths of in-flight script-allowed calls (canonical path + optional symlink invocationPath) (V4). */
	const activeScriptRuns = new Map<string, Set<string>>();
	/** Sticky per-session flag: true once any allowed non-readonly detached bash call has run (V4). */
	let detachedWriterTainted = false;
	/** Tool calls for inline-code bash invocations approved via a prompt card, eligible for post-run tip (V13). */
	const askedInline = new Set<string>();
	/**
	 * SPEC-decidable V21: by toolCallId, what an allowed call's card keeps, with the store and monitor it was checked
	 * against; written at its tool_result if it ran, and only into those same objects (setup() rebuilds both on a cwd change).
	 */
	const staged = new Map<string, { keeps: Keep[]; store: RuleStore; monitor: TraceMonitor }>();
	/** Cooldown tracker for post-run inline-code script suggestions (V13). */
	const suggester = new SuggestionTracker();
	/** The OS sandbox (spec §5, §14): session state, and where its per-run files and checkpoints live. */
	const box = new BoxState();
	const boxDir = path.join(home, ".pi", "agent", "pi-guard", "box");
	const checkpointBase = path.join(home, ".pi", "agent", "pi-guard", "checkpoints");
	const checkpoints = opts.checkpoints ?? new CheckpointStore(checkpointBase, { home });
	/** SPEC-decidable I.shadow (T21): crossing keys the session's boundary shadow has carded; rebuilt from the branch at session_start. Log only. */
	let boundarySeen = new Set<string>();
	/** SPEC-boundary I.boundary (T22): the session's boundary, built at session_start; /guard off and on replace it with a new value. */
	let sessionBoundary: Boundary | undefined;
	/**
	 * T22: the boundary's folders in each spelling a path may come in: real, without /private, and as the start folder spells it.
	 * While the box is off only the start folders: a folder a card granted would otherwise be written on the host with no box (G-P1.4-3).
	 */
	function folderSpellings(b: Boundary, e: Env): string[] {
		const start = physical(e.root) ?? e.root;
		return [...new Set(b.folders.filter((f) => box.enabled || f.from === "start").flatMap((f) => {
			const tail = within(start, f.path) ? start.slice(f.path.length) : undefined;
			const spelled = tail !== undefined && e.root.endsWith(tail) ? e.root.slice(0, e.root.length - tail.length) : undefined;
			return [f.path, f.path.replace(/^\/private(?=\/)/, ""), ...(spelled ? [spelled] : [])];
		}))];
	}
	/** T22 (Open question 5, G18): exact paths saved by the old "Always in this project" answer, filtered at session_start; none is written any more. */
	let legacyExact: string[] = [];
	/**
	 * SPEC-boundary I.boundary, V36 (T22): after a card answer, a new boundary value with the session's answers; the start
	 * folders are kept as built (never re-read from git). On Seatbelt the box and the file tools read its folders.
	 */
	function rebuildBoundary(e: Env): void {
		if (!sessionBoundary) return;
		const live = sessionBoundary.folders.filter((f) => f.from === "start").map((f) => f.path);
		sessionBoundary = buildBoundary(e, { paused, live, answers: box.folders(), exact: [...legacyExact, ...box.exact()], boxOff: boxOffWhy(), doors: doorView, tools: toolsView(), machines: machineView(), sockets: socketView() });
		if (boxDeps.backend?.name === "seatbelt") e.boundaryFolders = e.roots = folderSpellings(sessionBoundary, e);
	}
	/** Why no call runs in the box (V36: the view says so), or none when the box is on. */
	const boxOffWhy = (): string | undefined => (!box.configured ? "sandbox not set up" : box.enabled ? undefined : (box.note ?? "box off"));
	/** The held boundary, replaced by a new value when the box went on or off since it was built. */
	function heldBoundary(): Boundary | undefined {
		const boxOff = boxOffWhy();
		if (sessionBoundary && sessionBoundary.boxOff !== boxOff) {
			const { boxOff: _old, ...rest } = sessionBoundary;
			sessionBoundary = boxOff ? { ...rest, boxOff } : rest;
		}
		return sessionBoundary;
	}
	/** T23 (I.door): the session's door server once ready, its places, and what the view says about doors. */
	let doorServer: DoorServer | undefined;
	let doorAt: DoorPlaces | undefined;
	let doorView: string[] = [];
	/** T23 (D7): the boxed calls in flight that may call a door, by run id: the card's ctx, the call and its signal. */
	const doorRuns = new Map<string, { ctx: ExtensionContext; toolCallId: string; command: string; generation: number }>();
	const doorsReady = () => doorServer !== undefined && boxDeps.backend?.name === "seatbelt";
	/**
	 * SPEC-boundary I.job (T24): the session's job places, guard-door and this pi's start time, held apart from the door
	 * (doorAt goes when the relay exits; the jobs it left must still be checked and stopped). Set once the door is built.
	 */
	let jobAt: DoorPlaces | undefined;
	let jobRunner: JobRun | undefined;
	let jobSessionId: string | undefined;
	let piStart: string | undefined;
	/** D8: older starts of this session a reload adopted; their folders and records go at the session end. */
	let adoptedPlaces: NamedPlaces[] = [];
	/** D9: other starts' jobs found at this session's start. */
	let leftoverList: Leftover[] = [];
	/** T24 P3.2 (review G1 F10.2): door-job notices (exit 71) waiting for the next tool_result. */
	let pendingJobNotices: string[] = [];
	/** Gemini review #1, #3: each door job's first process, while this load runs (alive: not exited; stop: kill its group). */
	let doorJobLeaders = new Map<string, { alive: () => boolean; stop: () => void }>();
	/** Gemini review #2: why a door job could not run, logged when its scan ends it. */
	let doorJobWhy = new Map<string, string>();
	/** A door job not yet confirmed whose first process is still there may not be in its sandbox yet (Gemini review #1). */
	const doorJobStarting = (j: Job) => j.kind === "door" && doorJobLeaders.get(j.id)?.alive() === true;
	/** Gemini review #14: one job check at a time, whoever runs it (a tool_result, /guard stop, the session end). */
	async function onJobChain<T>(fn: () => Promise<T>): Promise<T> {
		const before = jobCheckChain;
		let done = () => {};
		jobCheckChain = new Promise<void>((r) => (done = r));
		try {
			await before;
			return await fn();
		} finally {
			done();
		}
	}
	/** Review C1 M4: gone owners (pid:start, by record name) whose jobs may still run (the stop left some, or the scan failed): their walks stay pending. */
	let heldOwners = new Map<string, string>();
	/** Review C1 H4: this start's job record was written at setup; jobs stay off without it. */
	let jobRecordOk = false;
	/** D9, review G1 F4.5: adoption, leftovers and the sweep, done once the door is built; the pending walks wait for it. */
	let jobsPrep: Promise<void> = Promise.resolve();
	/** The session's ctx, for notices from handlers that get none (tool_execution_end). */
	let uiCtx: ExtensionContext | undefined;
	/** D3: jobs on, apart from the person being there (the call's ctx adds that). */
	const jobsOn = () => boxDeps.backend?.name === "seatbelt" && box.configured && box.enabled && !paused && doorsReady() && jobAt !== undefined && jobRunner !== undefined && piStart !== undefined && jobRecordOk;
	const jobsReady = (ctx: { hasUI: boolean }) => jobsOn() && ctx.hasUI;
	/** T24 (D3, V36): why jobs are off this session, for the view and the prompt; undefined: on. */
	const jobsOffWhy = (ctx?: { hasUI: boolean }): string | undefined => {
		// Review C1 L1: admission needs a person in the session (jobsReady); the view and the prompt say so too (V36).
		if (ctx && !ctx.hasUI) return "no person in the session to answer a card";
		if (boxDeps.backend?.name !== "seatbelt") return boxDeps.backend ? "no Seatbelt sandbox here (Linux until T27)" : "no sandbox this session";
		if (paused) return "/guard off";
		if (!box.configured || !box.enabled) return box.note ?? "the sandbox is off";
		if (!doorsReady()) return doorView.find((d) => d.startsWith("off")) ?? "the door is not ready";
		if (!jobAt || !jobRunner || !piStart) return "guard-door cannot scan for jobs";
		if (!jobRecordOk) return "the job record cannot be written";
		return undefined;
	};
	/** The boundary value with the session's jobs and whether jobs are on (V36: the view and the prompt read only this). */
	const withJobs = (b: Boundary, ctx?: { hasUI: boolean }): Boundary => {
		const why = jobsOffWhy(ctx);
		const { jobsOn: _on, jobsOff: _off, ...rest } = b;
		return { ...rest, jobs: box.jobs.viewLines("box"), doorJobs: box.jobs.viewLines("door"), ...(why !== undefined ? { jobsOff: why } : { jobsOn: true as const }) };
	};
	/** The status line's leftover text: what other starts left in the sandbox. */
	const leftoverText = (): string | undefined => {
		const stopped = leftoverList.filter((l) => l.owner === "gone" && l.stopped && !l.procs.length).length;
		const running = leftoverList.filter((l) => l.procs.length).length;
		const s = [stopped ? `${stopped} left by an ended session, stopped` : "", running ? `${running} running in another session` : ""].filter(Boolean);
		return s.length ? s.join(" · ") : undefined;
	};
	/** SPEC-boundary I.job (D9b): /guard jobs. */
	function jobsLines(): string[] {
		const out = ["pi-guard jobs"];
		const mine = box.jobs.viewLines();
		out.push(...(mine.length ? mine.map((l) => `  ${l}`) : ["  no job of this session runs in the sandbox"]));
		const why = jobsOffWhy();
		if (why !== undefined) out.push(`  jobs are off: ${printable(why)}`);
		if (leftoverList.length) {
			out.push("left by other sessions:");
			for (const l of leftoverList) {
				const state = l.owner === "alive" ? "owner running" : l.owner === "gone" ? (l.procs.length ? "owner gone, still running" : "owner gone, stopped") : "owner unknown";
				out.push(`  ${l.name} (pi ${l.pid}, ${state})${l.procs.length ? `: ${procsText(l.procs)}` : ""}`);
				for (const j of l.jobs) out.push(`    ${l.name}:${j.id}  ${printable((j.command.split("\n")[0] ?? "").slice(0, 80))}`);
			}
		}
		out.push("/guard stop <id> stops one (a leftover by <name>:jN or <name>:dN, only when its owner is gone).");
		return out;
	}
	/** SPEC-boundary I.job (D9b, OQ6, OQ7): /guard stop <id>. */
	async function stopJob(id: string, ctx?: ExtensionContext): Promise<string> {
		const run = jobRunner;
		if (!run) return "pi-guard: jobs are not set up this session; nothing to stop";
		const lo = /^([0-9a-f]{8}(?:-[0-9a-f]{8})?):([jd]\d+)$/.exec(id);
		if (lo) {
			const l = leftoverList.find((x) => x.name === lo[1]);
			const j = l?.jobs.find((x) => x.id === lo[2]);
			if (!l || !j) return `pi-guard: no such job: ${printable(id)}`;
			if (l.owner !== "gone") return `pi-guard: ${printable(id)} belongs to a session that may still run (pi ${l.pid}); it stops when that session ends`;
			// Review C1 H1: only this job's own run marker (checked when its record was read). A session marker flags every job
			// of that session, so it never singles one out.
			const markers = ownPathsOk(j, boxDir) ? presentMarkers([j.marker]) : [];
			if (!markers.length) return `pi-guard: ${printable(id)} cannot be stopped by itself (its marker is gone)`;
			let left: JobProc[];
			try {
				left = await stopJobs(run, j.control, markers);
			} catch (e) {
				return `pi-guard: could not stop ${printable(id)} (${e instanceof Error ? e.message : String(e)})`;
			}
			logJob(left.length ? "left" : "stopped", { ...j, id, procs: left.length ? left : j.procs });
			if (!left.length) l.jobs = l.jobs.filter((x) => x !== j);
			// What still runs under the leftover's markers, for the view; a failed scan keeps what was known.
			const rec = jobAt && readJobRecord(path.join(path.dirname(jobAt.socket), `${l.name}.jobs`), jobAt, boxDir);
			let scanned = false;
			if (rec) {
				try {
					l.procs = [...(await scanGroups(run, jobGroups(rec.jobs, rec.control, rec.sessionMarkers))).values()].flat();
					scanned = true;
				} catch {}
			}
			// Review C1 M4: nothing of that owner runs any more: its walks are no longer held, and settle now.
			if (scanned && !l.procs.length && heldOwners.delete(l.name) && ctx) await finishWalks(ctx, box.generation);
			return left.length ? `pi-guard: ${printable(id)} still runs after the stop: ${procsText(left)}` : `pi-guard: stopped ${printable(id)}`;
		}
		const j = box.jobs.get(id);
		if (!j) return `pi-guard: no such job: ${printable(id)}`;
		// Review C1 M7: with its marker gone nothing singles this job out; it is never reported stopped.
		const markers = presentMarkers([j.marker]);
		if (!markers.length) return `pi-guard: ${j.id} cannot be stopped by itself (its marker is gone); it stops when the session ends`;
		// Gemini review #1: a door job's first process, if still there, may not be in its sandbox yet: stopped by its group.
		doorJobLeaders.get(j.id)?.stop();
		let left: JobProc[] = [];
		try {
			left = await stopJobs(run, j.control, markers);
		} catch (e) {
			return `pi-guard: could not stop ${j.id} (${e instanceof Error ? e.message : String(e)})`;
		}
		const c = await onJobChain(() => checkJobs(boxDeps, { sessions: sessionMarkers(), starting: doorJobStarting }));
		for (const x of c.ended) logJob(x.id === j.id ? "stopped" : "end", x, doorJobWhy.get(x.id));
		saveJobRecord();
		const still = box.jobs.get(j.id);
		if (left.length || still) return `pi-guard: ${j.id} still runs after the stop: ${procsText(left.length ? left : (still?.procs ?? []))}`;
		return `pi-guard: stopped ${j.id}`;
	}
	/** The session markers a scan or stop names: this start's and those of the starts it adopted. */
	const sessionMarkers = () => (jobAt ? [jobMarkerOf(jobAt), ...adoptedPlaces.map((a) => a.sessionMarker)] : []);
	function logJob(event: JobEntry["event"], j: Job, why?: string): void {
		try {
			pi.appendEntry(LOG_TYPE, { type: "job", event, id: j.id, kind: j.kind, runId: j.runId, command: j.command, pids: j.procs.map((p) => p.pid), ...(why ? { why } : {}), at: new Date().toISOString() } satisfies JobEntry);
		} catch {}
	}
	/** D9: the job record beside the owner record, rewritten after each change of the table. */
	function saveJobRecord(): boolean {
		if (!jobAt || !piStart || jobSessionId === undefined) return false;
		try {
			fs.mkdirSync(path.dirname(jobAt.socket), { recursive: true, mode: 0o700 });
			writeJobRecord(jobRecordOf(jobAt), { session: jobSessionId, name: path.basename(jobAt.shims), owner: { pid: process.pid, start: piStart }, markers: jobAt.markers, control: jobAt.control, sessionMarkers: sessionMarkers(), jobs: box.jobs.live(), at: new Date().toISOString() });
			return true;
		} catch {
			return false;
		}
	}
	/** Nothing runs under the session's markers any more: its markers folders and records go (those of adopted starts too). */
	function dropJobPlaces(): void {
		const at = jobAt;
		if (!at) return;
		const own = doorServer ? [] : [ownerFile(at)];
		for (const p of [at.markers, jobRecordOf(at), ...own, ...adoptedPlaces.flatMap((a) => [a.markers, a.record, a.owner])]) {
			try {
				fs.rmSync(p, { recursive: true, force: true });
			} catch {}
		}
		adoptedPlaces = [];
	}
	function forgetJobPlaces(): void {
		// Gemini review #11: nothing of the last session's door jobs reaches the next one.
		pendingJobNotices = [];
		doorJobLeaders = new Map();
		doorJobWhy = new Map();
		jobAt = undefined;
		jobRunner = undefined;
		jobSessionId = undefined;
		piStart = undefined;
		adoptedPlaces = [];
		leftoverList = [];
		heldOwners = new Map();
		jobRecordOk = false;
		delete boxDeps.jobRun;
		box.jobs.clear();
	}
	/**
	 * SPEC-boundary I.job, V39 (T24, D8): stops every job of the session (its markers and the session markers), scans again,
	 * runs each job's walk once more and logs jobs-end. clean: nothing is left, and the markers and record are gone; else
	 * they stay for a later session. Runs whatever /guard off, /guard box off or the relay say (review G1 F5.3).
	 */
	async function endJobs(reason: "shutdown" | "switch"): Promise<{ stopped: Job[]; left: JobProc[]; clean: boolean }> {
		const run = jobRunner;
		const at = jobAt;
		if (!run || !at) return { stopped: [], left: [], clean: true };
		const live = box.jobs.live();
		const sessions = sessionMarkers();
		// T24 P3.2 (review G1 F6.6): grouped by control: box jobs and the session markers with the session's, each door job with its own.
		const groups = jobGroups(live, at.control, sessions);
		let left: JobProc[] = [];
		let failed = false;
		// Gemini review #1: door jobs' first processes that may not be in their sandbox yet are stopped by their group first.
		for (const j of live) if (j.kind === "door") doorJobLeaders.get(j.id)?.stop();
		if (groups.length) {
			try {
				await stopGroups(run, groups);
			} catch {
				failed = true;
			}
			try {
				left = [...(await scanGroups(run, groups)).values()].flat();
			} catch {
				failed = true;
			}
		}
		// Review C1 H7: the walks run whatever the stop or the scan did; a scan that fails ends nothing and the end is not clean.
		const c = live.length ? await onJobChain(() => checkJobs(boxDeps, { sessions, starting: doorJobStarting })) : { ended: [] as Job[] };
		if ("failed" in c && c.failed) failed = true;
		for (const j of c.ended) logJob("stopped", j);
		const still = box.jobs.live();
		for (const j of still) logJob("left", j, failed ? "the stop or the scan after it failed" : undefined);
		const pids = [...new Set([...left.map((p) => p.pid), ...still.flatMap((j) => j.procs.map((p) => p.pid))])];
		try {
			pi.appendEntry(LOG_TYPE, { type: "jobs-end", reason, stopped: c.ended.map((j) => j.id), left: pids, at: new Date().toISOString() } satisfies JobsEndEntry);
		} catch {}
		const clean = !failed && !pids.length && !still.length;
		if (clean) {
			box.jobs.clear();
			dropJobPlaces();
		} else saveJobRecord();
		return { stopped: c.ended, left, clean };
	}
	/** SPEC-boundary V34 (T22): what bashRoute reads beyond the box state; T23: the programs a ready door serves. */
	/** T23 (D5): the programs a ready door serves: the process-list helper (P2.1), ssh and git (P2.2; no scp or rsync, owner decision 2026-12-20). */
	const DOOR_SERVED: ReadonlySet<string> = new Set([...HELPER_PROGRAMS, "ssh", "git", "herdr"]);
	/** P2.3: the environment plain doors read (pi's own herdr pane, the host PATH); tests pass a fake. */
	const doorPenv = (): NodeJS.ProcessEnv => opts.door?.penv ?? process.env;
	// Review P2.2 F13 (V17): with no person present a door can only refuse, so a call keeps the f432068 route and blocks
	// where aeb7e07 blocked, instead of running its other commands in the box first.
	/** Codex P2.4 #7: the doors a call by name reaches: the fixed ones and each program linked at a socket card's door per call. */
	const servedNow = (): ReadonlySet<string> => {
		const linked = [...box.answers.values()].flatMap((a) => (a.kind === "socket" && a.door ? [a.door] : []));
		return linked.length ? new Set([...DOOR_SERVED, ...linked]) : DOOR_SERVED;
	};
	const routeCtx = (ctx: ExtensionContext): RouteCtx => ({ backend: boxDeps.backend?.name, hasUI: ctx.hasUI, paused, ...(doorsReady() && ctx.hasUI ? { doors: servedNow() } : {}) });
	/** T23 P2.4 (V36): the sockets answered for this session, as the view lists them. */
	const socketView = () => [...box.answers.values()].flatMap((a) => (a.kind !== "socket" ? [] : [`${a.path} (${a.door === undefined ? "session" : `door: ${a.door}, asked each call`})`]));
	/** T23 P2.4 (I.door, I.wall): socket cards need a ready door (Global Constraints: Seatbelt and doors ready); else the f432068 route. */
	const socketOpts = (policy: BoxPolicy, e: Env): WallSocketOpts | undefined => {
		if (!doorsReady()) return undefined;
		const where = { env: e, boundary: heldBoundary() ?? { folders: [] }, writable: [...policy.writable, ...policy.allowExact] };
		const shims = new Set<string>(SHIM_PROGRAMS);
		const noPlain = (n: string) => builtinDoorFamily(n) !== undefined || shims.has(n);
		const resolve = (p: string) => resolveOnHost(p, doorPenv().PATH, (dir) => boxCanWrite(dir, where));
		return { penv: doorPenv(), dialer: (proc) => socketDialer(proc, { resolve, boxWritable: (p) => boxCanWrite(p, where), refused: refusedDoorProgram, noPlain }) };
	};
	/** T23 P2.2 (V36): the machines answered for this session, as the view lists them. */
	const machineView = () => box.machines().map((m) => `${m} (session)`);
	/** T23 P2.2 (V36): the boundary value with the machines answered now. */
	function setMachineView(): void {
		if (sessionBoundary) sessionBoundary = { ...sessionBoundary, machines: machineView() };
	}
	/** T23 P2.2 (I.boundary, Open question 23): a door card's session answer or refusal, written into the session. */
	function logDoorAnswer(e: Env, entry: DoorAnswerWhat): void {
		try {
			pi.appendEntry(LOG_TYPE, { type: "door-answer", root: physical(e.root) ?? e.root, at: new Date().toISOString(), ...entry } as DoorAnswerEntry);
		} catch {}
	}
	const boxDeps: BoxDeps = {
		backend: undefined,
		store: checkpoints,
		lockBase: checkpointBase,
		boxDir,
		state: box,
		boundary: { seen: () => boundarySeen, next: (s) => void (boundarySeen = s) },
		door: () => (doorsReady() && doorAt ? { places: doorAt, waitMs: cardTimeoutMs + 10_000 } : undefined),
		// T24 (I.job, D3): every boxed run gets its markers while jobs are on, so a job it leaves is found at its end.
		jobs: () => (jobsOn() && jobAt ? { places: jobAt } : undefined),
		owner: () => (piStart ? { pid: process.pid, start: piStart } : undefined),
	};

	/** T23 (D1): stops the session's door: the relay exits, open door cards close, nothing more runs at it. */
	function stopDoors(o: { keepMarkers?: boolean } = {}): void {
		doorServer?.stop(o);
		doorServer = undefined;
		doorAt = undefined;
		doorView = [];
		doorRuns.clear();
	}

	/** T23 (V36): the boundary value with the doors the view lists now. */
	function setDoorView(view: string[]): void {
		doorView = view;
		if (sessionBoundary) sessionBoundary = { ...sessionBoundary, doors: [...view] };
	}

	/** T23 (I.door, D6): what doorVerdict reads for one request, from the call's own run entry. */
	function doorCtxOf(req: DoorRequest, generation: number): BuiltinCtx | undefined {
		const run = doorRuns.get(req.run);
		const b = heldBoundary();
		if ((run && run.generation !== generation) || box.generation !== generation || !b) return undefined;
		// A run not in flight still gets the verdict's own refusal (from the session's current store and env).
		const held = run ? setup(run.ctx) : store && monitor && env ? { store, monitor, env } : undefined;
		if (!held) return undefined;
		const { store: st, monitor: mon, env: e } = held;
		const inflight = new Set([...doorRuns].filter(([, r]) => r.generation === generation).map(([id]) => id));
		const answers = new Map<string, "once" | "session">([...box.answers.values()].map((a) => [a.key, a.scope] as const));
		for (const k of box.doorAnswers.keys()) answers.set(k, "session");
		// Review 2, finding 9: what this run's own box may write (its once grants among them) counts as the box's.
		const policy = run ? box.boxed.get(run.toolCallId)?.policy : undefined;
		const writable = policy ? [...policy.writable, ...policy.allowExact] : [];
		const where = { env: e, boundary: b, writable };
		return {
			env: e,
			boundary: b,
			writable,
			rules: st.all().map((r) => r.rule),
			marked: mon.taint !== null,
			answers,
			refused: box.refusals,
			inflight,
			resolve: (p) => resolveOnHost(p, doorPenv().PATH, (dir) => boxCanWrite(dir, where)),
			exists: (p) => fs.existsSync(p),
			// P2.3 (review F9): herdr calls that type into or close this pane are refused at the door.
			...(doorPenv().HERDR_PANE_ID ? { ownPane: doorPenv().HERDR_PANE_ID } : {}),
			// P2.2: the built-in doors.
			machines: new Set(box.machines()),
			sandboxes: st.settings.sandboxes ?? [],
			monitor: mon,
			preflight: (argv, cwd) => gitPreflight(parseCommand(argv.map(shellQuote).join(" "), cwd, e).commands, e, { inflight: 0 }),
			gitConfig: (cwd) => {
				const git = resolveOnHost("git", process.env.PATH, (dir) => boxCanWrite(dir, where));
				return git && doorAt ? readGitConfig(git, cwd, doorAt.home) : Promise.reject(new Error("no git"));
			},
		};
	}

	/** T23 (D7): the door card, on the card chain (never two open), closed by the call's end, Esc or the caller hanging up. */
	async function askDoor(card: DoorCard, req: DoorRequest, signal: AbortSignal, generation: number): Promise<DoorAnswer> {
		const run = doorRuns.get(req.run);
		if (!run || run.generation !== generation) return "aborted";
		// P2.2 (V27): a push card shows today's push review.
		const pushAt = card.key === "push" ? card.argv.indexOf("push") : -1;
		const push = pushAt > 0 && card.cwd ? await pushSummary({ kind: "push", cwd: card.cwd, args: card.argv.slice(pushAt + 1) }).catch(() => undefined) : undefined;
		const m = doorCardModel(card, run.command, push);
		const both = run.ctx.signal ? AbortSignal.any([signal, run.ctx.signal]) : signal;
		// Review 2, finding 6 (V33): a card queued behind another is not shown when that one refused its key, or when its
		// call ended or the session changed while it waited.
		let shown = true;
		const mine = cardChain.then((): CardOutcome | Promise<CardOutcome> => {
			if (box.generation !== generation || !doorRuns.has(req.run)) return (shown = false), { choice: "aborted" };
			if (box.refused(card.key)) return (shown = false), { choice: { answer: "no", offer: 0 } };
			// The refusal is kept before the next queued card looks (the server's answered hook runs only after this chain moves on).
			return askCard(m, run.ctx, performance.now(), both).then((o) => {
				const a = typeof o.choice === "object" ? o.choice.answer : o.choice;
				if (a === "no" && box.generation === generation) box.refuse(card.key);
				return o;
			});
		});
		cardChain = mine.catch(() => undefined);
		const o = await mine;
		if (!shown) return typeof o.choice === "object" ? "no" : "aborted";
		// The helper asks once (I.keep); a built-in card's This session is the exact call (offer 0) or the machine (offer 1).
		const answer: DoorAnswer =
			typeof o.choice === "object" ? (o.choice.answer === "session" ? (card.door !== "builtin" ? "once" : o.choice.offer === 1 ? "machine" : "session") : o.choice.answer) : o.choice;
		if (box.generation === generation)
			try {
				pi.appendEntry(LOG_TYPE, { type: "wall-card", toolCallId: run.toolCallId, cards: [{ key: card.key, text: m.title, answer, kind: card.door === "plain" ? "door" : card.door, ...(o.askMs !== undefined ? { askMs: Math.round(o.askMs) } : {}) }] } satisfies WallCardEntry);
			} catch {}
		return answer;
	}

	/**
	 * T23 (I.door, D3): builds the door and starts its relay, without holding session_start. Until it is ready, and when it
	 * cannot be (no compiler, a failed build, a socket path too long), calls keep the f432068 route; the view says why.
	 */
	function startDoors(ctx: ExtensionContext, e: Env, generation: number, prepDone: () => void = () => {}): void {
		const sessionId = (ctx.sessionManager as { getSessionId?: () => string }).getSessionId?.() ?? `${process.pid}-${Date.now()}`;
		// Review 2, finding 4: this start's own places; a late stop of an earlier start of this session leaves them alone.
		const places = doorPlaces(e, sessionId, randomBytes(4).toString("hex"));
		const off = (why: string) => box.generation === generation && setDoorView([`off (${why})`]);
		if (Buffer.byteLength(places.socket) >= SUN_PATH_MAX) return void (off(`the socket path is too long: ${places.socket}`), prepDone());
		// Until the relay listens, calls keep the f432068 route; the view says the door is on its way.
		setDoorView(["process list (helper): starting"]);
		void (opts.door?.build ?? ((p: DoorPlaces) => buildDoor(p)))(places)
			.then(async (built) => {
				// T24 (I.job): job places and guard-door before the relay, and apart from it (trap: doorAt goes when it exits).
				if (built.ok && box.generation === generation) {
					try {
						await setupJobs(ctx, places, built.path, sessionId, generation);
					} catch {}
				}
				prepDone();
				if (box.generation !== generation) return;
				if (!built.ok) return void off(built.why);
				const server = new DoorServer({
					binary: built.path,
					places,
					...(piStart ? { ownerStart: piStart } : {}),
					// T24 (D8): a relay that exits keeps the markers while the session has job places (endJobs clears them).
					keepMarkers: () => jobAt === places,
					...(opts.door?.spawnRelay ? { spawnRelay: opts.door.spawnRelay } : {}),
					...(opts.door?.helper ? { helper: opts.door.helper } : {}),
					...(opts.door?.program ? { program: opts.door.program } : {}),
					...(opts.door?.penv ? { penv: opts.door.penv } : {}),
					// Review 2, finding 7: the relay died: this session's calls go back to the f432068 route, and the view says so.
					onExit: () => {
						if (doorServer !== server) return;
						doorServer = undefined;
						doorAt = undefined;
						setDoorView(["off (the door relay exited)"]);
						refreshStatus(ctx);
					},
					// T24 P3.2 (I.job, D10): door jobs, recorded in this session's table and record.
					jobs: {
						ready: (req) => {
							const run = doorRuns.get(req.run);
							return !!run && run.generation === generation && box.generation === generation && jobAt === places && jobsReady(run.ctx);
						},
						place: () => {
							if (jobAt !== places || box.generation !== generation) return undefined;
							const id = box.jobs.reserve("door");
							return { id, dir: doorJobDir(places, Number(id.slice(1))), markerRoot: path.dirname(places.markers), log: jobLogOf(places, id) };
						},
						started: (req, j) => {
							// Gemini review #3: a session that ended meanwhile records nothing; the server stops the job.
							if (box.generation !== generation || jobAt !== places) return false;
							doorJobLeaders.set(j.id, { alive: j.alive, stop: j.stop });
							const job = box.jobs.add({ kind: "door", runId: req.run, command: j.argv.map(shellQuote).join(" "), startedAt: new Date().toISOString(), marker: j.marker, control: j.control, procs: [], walkFile: "", unconfirmed: true }, j.id);
							logJob("start", { ...job, procs: [{ pid: j.pid, ppid: process.pid, pgid: j.pid, start: "0.000000", comm: path.basename(j.program) }] });
							saveJobRecord();
							refreshStatus(ctx);
							return true;
						},
						failed: (id, why) => {
							if (box.generation !== generation) return;
							// Told at the next result either way. Gemini review #2: the job stays in the table until a scan of its own
							// marker finds nothing (a process it forked first may run on); the scan ends it and logs why.
							pendingJobNotices.push(why);
							doorJobWhy.set(id, why);
						},
					},
					hooks: {
						ctx: (req) => doorCtxOf(req, generation),
						ask: (card, req, signal) => askDoor(card, req, signal, generation),
						answered: (card, answer) => {
							if (box.generation !== generation) return;
							// V33: a refused key is not asked again this session. The helper asks once (I.keep): no session answer.
							if (answer === "no") {
								box.refuse(card.key);
								if (card.door !== "helper") logDoorAnswer(e, { key: card.key, scope: "refused", kind: "other" });
								return;
							}
							// P2.2 (I.keep, Open question 23): a machine for the session, written into the session at once.
							if (card.door !== "builtin") return;
							if (answer === "machine" && card.machine !== undefined && card.offers?.includes("machine")) {
								const key = crossingKey({ kind: "machine", name: card.machine });
								box.doorAnswer({ key, kind: "machine", machine: card.machine });
								logDoorAnswer(e, { key, scope: "session", kind: "machine", machine: card.machine });
								setMachineView();
								refreshStatus(ctx);
							}
						},
						// Review P2.2 F17 (V21): an exact call answered "session" is kept once its program started, never before.
						started: (card, answer) => {
							if (box.generation !== generation) return;
							// P2.3 (I.keep): a plain call or the helper run on a Once, listed by /guard keep (never kept, Override 5).
							if (card.door !== "builtin" && card.door !== "door-job" && answer === "once") box.doorOnce.push({ key: card.key, kind: card.door === "helper" ? "helper" : "plain", argv: [...card.argv] });
							if (card.door !== "builtin" || answer !== "session" || !card.offers?.includes("session")) return;
							const where = card.where !== undefined ? { where: card.where } : {};
							box.doorAnswer({ key: card.key, kind: "builtin", argv: [...card.argv], ...where });
							logDoorAnswer(e, { key: card.key, scope: "session", kind: "builtin", argv: [...card.argv], ...where });
						},
						// Review P2.2 F13, F15: read at the choke point right before a door program starts.
						live: (req) => {
							const run = doorRuns.get(req.run);
							if (!run || run.generation !== generation || box.generation !== generation) return undefined;
							return { hasUI: run.ctx.hasUI, marked: setup(run.ctx).monitor.taint !== null };
						},
						record: (req, rec: DoorRecord) => {
							const run = doorRuns.get(req.run);
							if (!run || box.generation !== generation) return;
							try {
								pi.appendEntry(LOG_TYPE, { type: "door", toolCallId: run.toolCallId, door: rec } satisfies DoorEntry);
							} catch {}
						},
					},
				});
				const ok = await server.start();
				// Review C1 M3: a server that does not go live keeps the markers and the job record while this start has job
				// places (endJobs decides about them, never the door).
				const drop = () => server.stop({ keepMarkers: jobAt === places || jobAt === undefined });
				if (box.generation !== generation) return void drop();
				if (!ok) {
					drop();
					return void off("the door relay did not start");
				}
				// Review 2, finding 12b: a box that cannot start (no scratch volume, a failed self-test) never calls a door.
				const boxOk = await box.ready.catch(() => false);
				if (box.generation !== generation) return void drop();
				if (!boxOk) {
					drop();
					return void off("the sandbox did not start");
				}
				// Review C1 M3: the relay exited while the box got ready (its onExit saw no published server): never published.
				if (server.stopped) return void off("the door relay exited");
				doorServer = server;
				doorAt = places;
				setDoorView(["process list (helper)", "ssh, git (built-in)", "herdr and other programs (plain: a card for each call)"]);
				refreshStatus(ctx);
			})
			.catch((err) => off(`the door could not start: ${err instanceof Error ? err.message : String(err)}`))
			.finally(prepDone);
	}

	/**
	 * T24 (I.job, D8, D9; review G1 F4.5): once the door is built: this pi's start time, the job places and guard-door; then
	 * adopt this session's jobs from an earlier start in this pi (reload), name or stop other starts' jobs (stopped only when
	 * their owner is gone), and sweep stale door places, keeping every place a leftover still needs.
	 */
	async function setupJobs(ctx: ExtensionContext, places: DoorPlaces, binary: string, sessionId: string, generation: number): Promise<void> {
		const run = opts.jobRun?.(binary) ?? jobRunOf(binary);
		const start = await startOf(run, process.pid);
		if (box.generation !== generation) return;
		jobAt = places;
		jobRunner = run;
		boxDeps.jobRun = run;
		jobSessionId = sessionId;
		piStart = start;
		const sDir = path.dirname(places.socket);
		const mine = path.basename(places.shims);
		let names: string[] = [];
		try {
			names = fs.readdirSync(sDir).filter((n) => /^[0-9a-f]{8}(?:-[0-9a-f]{8})?\.jobs$/.test(n)).map((n) => n.slice(0, -".jobs".length));
		} catch {}
		const recs = names.filter((n) => n !== mine).map((name) => ({ name, file: path.join(sDir, `${name}.jobs`), rec: readJobRecord(path.join(sDir, `${name}.jobs`), places, boxDir) }));
		const keep = new Set<string>();
		const found: Leftover[] = [];
		const held = new Map<string, string>();
		// D8: every record of this session in this pi (pid and start time) is an earlier load of it: a reload. All of them are
		// adopted, newest first (review C1 M2: A, B, then C takes both A's and B's places; a job is adopted once, by id, and
		// only while its marker is there: a job that ended took its marker with it).
		const reloads = start ? recs.filter((x) => x.rec && x.rec.session === sessionId && x.rec.owner.pid === process.pid && x.rec.owner.start === start).sort((p, q) => ((q.rec?.at ?? "") > (p.rec?.at ?? "") ? 1 : -1)) : [];
		for (const x of reloads) {
			for (const j of x.rec?.jobs ?? []) {
				if (box.jobs.get(j.id) || !fs.existsSync(j.marker)) continue;
				box.jobs.adopt(j);
				logJob("adopted", j);
			}
			// Review C1 H3: its places are derived from its checked name, never taken from the record.
			const np = namedPlaces(places, x.name);
			if (np) adoptedPlaces.push(np);
			keep.add(x.name);
		}
		// Review C1 H4, H5: this start's record (its adopted starts' session markers, their jobs) is written before any call
		// can start a job and before an old record is marked adopted. A record that cannot be written: jobs stay off.
		jobRecordOk = saveJobRecord();
		if (jobRecordOk)
			for (const x of reloads)
				try {
					if (x.rec) writeJobRecord(x.file, { ...x.rec, adoptedBy: mine });
				} catch {}
		/** Review C1 H5: an adoption counts only when the adopter's record is there, checked, and names the adopted start. */
		/** Gemini review #10: following adoptedBy never loops (a cycle adopts nothing: each record is a leftover then). */
		const recMap = new Map(recs.map((y) => [y.name, y.rec] as const));
		const adopter = (r: { name: string }) => adopterOf(r.name, recMap, (n) => namedPlaces(places, n)?.sessionMarker);
		for (const x of recs) {
			const r = x.rec;
			// A record that cannot be read proves nothing: its places stay (fail closed).
			if (!r) {
				keep.add(x.name);
				continue;
			}
			if (reloads.includes(x) || adopter(r) !== undefined) continue;
			const owner = await ownerAlive(run, r.owner);
			const groups = jobGroups(r.jobs, r.control, r.sessionMarkers);
			let procs: JobProc[] = [];
			let ok = true;
			try {
				procs = groups.length ? [...(await scanGroups(run, groups)).values()].flat() : [];
			} catch {
				ok = false;
			}
			let stopped = false;
			// Stopped only when guard-door says the owner is gone (exit 1); alive or unknown: named, never stopped.
			if (ok && owner === "gone" && procs.length) {
				try {
					procs = await stopGroups(run, groups);
					stopped = true;
				} catch {
					ok = false;
				}
			}
			// Review C1 M9: each job is logged by what still runs under its own marker after the stop (a failed scan: left).
			if (stopped) {
				let after: Map<string, JobProc[]> | undefined;
				try {
					after = procs.length ? await scanGroups(run, jobGroups(r.jobs, r.control)) : new Map();
				} catch {}
				for (const j of r.jobs) {
					const mine = after?.get(j.marker) ?? [];
					logJob(!after || mine.length ? "left" : "stopped", { ...j, id: `${x.name}:${j.id}`, ...(mine.length ? { procs: mine } : {}) });
				}
			}
			if (owner !== "gone" || !ok || procs.length) keep.add(x.name);
			if (owner === "gone" && (!ok || procs.length)) held.set(x.name, `${r.owner.pid}:${r.owner.start}`);
			if (r.jobs.length || procs.length || stopped) found.push({ name: x.name, pid: r.owner.pid, owner: ok ? owner : "unknown", jobs: r.jobs, procs, stopped });
		}
		// An adopted start's places stay as long as the start that adopted them does (to a fixed point: review C1 M2).
		for (let grew = true; grew; ) {
			grew = false;
			for (const x of recs) {
				const by = x.rec && adopter(x.rec);
				if (by !== undefined && !keep.has(x.name) && (by === mine || keep.has(by))) {
					keep.add(x.name);
					grew = true;
				}
			}
		}
		if (box.generation !== generation) return;
		leftoverList = found;
		heldOwners = held;
		refreshStatus(ctx);
		await sweepStale(places, { keep: (n) => keep.has(n) }).catch(() => []);
		if (!ctx.hasUI) return;
		for (const l of found) {
			const what = l.procs.length ? procsText(l.procs) : l.jobs.map((j) => j.id).join(", ");
			if (l.owner === "gone") ctx.ui.notify(l.procs.length ? `pi-guard: an ended session left jobs in the sandbox that could not be stopped: ${what}. /guard jobs lists them.` : `pi-guard: an ended session left jobs running in the sandbox (${l.jobs.map((j) => printable(j.command.split("\n")[0] ?? "")).join(", ")}); stopped.`, "warning");
			else ctx.ui.notify(`pi-guard: another pi session still runs jobs in the sandbox: ${what}. They stop when that session ends.`, "info");
		}
	}

	/** Spec 2026-12-10 §7: walks a session that died left behind (links.ts). A root one cannot finish stays out of the box. */
	async function finishWalks(ctx: ExtensionContext, generation: number): Promise<void> {
		// T24 (review G1 F4.5): a walk with an owner (a pi that ran jobs) waits for adoption, the leftover stop and the sweep,
		// and is left to its owner while that runs. Walks with no owner settle at once, as before (no wait for the door build).
		const owned = (() => {
			try {
				return fs.readdirSync(boxDir).some((n) => n.endsWith(".walk") && /"owner":/.test(fs.readFileSync(path.join(boxDir, n), "utf8")));
			} catch {
				return false;
			}
		})();
		if (owned) await jobsPrep;
		if (box.generation !== generation) return;
		const seen = new Map<string, Promise<boolean>>();
		const skip = (w: { owner?: { pid: number; start: string } }) => {
			const o = w.owner;
			if (!o) return false;
			const k = `${o.pid}:${o.start}`;
			// Review C1 M4: a gone owner whose jobs the stop left running (or could not scan): they may still write.
			if ([...heldOwners.values()].includes(k)) return true;
			if (!seen.has(k)) seen.set(k, jobRunner ? ownerAlive(jobRunner, o).then((l) => l !== "gone") : Promise.resolve(pidAlive(o.pid)));
			return seen.get(k) as Promise<boolean>;
		};
		const r = await finishPendingWalks(boxDir, (root, id, rels) => restoreMissing(checkpoints, root, id, rels), { skip });
		// P1.1 review finding 2: a session that started since changes nothing of the new one.
		if (box.generation !== generation) return;
		for (const root of r.stuckRoots) box.unchecked.add(root);
		if (!ctx.hasUI) return;
		if (r.walls.length) ctx.ui.notify(`pi-guard: an earlier sandboxed run did not finish; settled what it left: ${r.walls.join("; ")}`, "warning");
		if (r.stuckRoots.length) ctx.ui.notify(`pi-guard: an earlier sandboxed run left ${r.stuckRoots.join(", ")} in a state pi-guard cannot check; calls there get a card until it is fixed.`, "warning");
	}

	/** Spec 2026-12-10 §5: the Seatbelt box needs its scratch volume; without it boxing is off this session. */
	async function attachScratch(ctx: ExtensionContext, generation: number): Promise<boolean> {
		try {
			const scratch = await (opts.scratch ?? (() => ensureScratch({ image: path.join(home, ".pi", "agent", "pi-guard", "scratch.sparseimage"), mount: path.join(home, ".pi-guard-scratch"), sizeGb: 20 })))();
			if (box.generation !== generation) return false;
			box.scratch = scratch;
			return true;
		} catch (err) {
			if (box.generation !== generation) return false;
			box.enabled = false;
			box.note = "box off: no scratch volume";
			if (ctx.hasUI) ctx.ui.notify(`pi-guard: the sandbox's scratch volume could not be attached (${err instanceof Error ? err.message : String(err)}). Calls that would run in the sandbox get a card this session.`, "warning");
			refreshStatus(ctx);
			return false;
		}
	}

	/** Spec §8: prove the walls hold before the first boxed run. Runs in a temp probe dir; on failure boxing stays off this session. */
	async function selfTest(ctx: ExtensionContext, backend: BoxBackend, e: Env, generation: number): Promise<boolean> {
		let probe: string | undefined;
		let res: { ok: boolean; detail: string; shell?: BoxShell };
		try {
			probe = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-probe-")));
			const policy = buildPolicy(e, { caches: false, processEnv: process.env, scratch: box.scratch });
			res = await backend.selfTest({ ...policy, writable: [...policy.writable, probe] }, probe);
			if (box.generation !== generation) return false;
			if (res.ok) box.shell = res.shell ?? DEFAULT_SHELL;
			// SPEC-boundary T21: the box-cost probe starts its box under this policy and never builds one of its own.
			if (res.ok) box.probePolicy = policy;
		} catch (err) {
			res = { ok: false, detail: String(err) };
		} finally {
			if (probe) fs.rmSync(probe, { recursive: true, force: true });
		}
		if (box.generation !== generation) return false;
		if (!res.ok) {
			box.enabled = false;
			box.note = "box off: self-test failed";
			if (ctx.hasUI) ctx.ui.notify(`pi-guard: the sandbox self-test failed (${res.detail}). Calls that would run in the sandbox get a card this session.`, "warning");
			refreshStatus(ctx);
		}
		return res.ok;
	}

	/** Feed one finished call to the monitor: its words, and its result when a third party wrote it. */
	function observeResult(st: RuleStore, mon: TraceMonitor, e: Env, cwd: string, tool: string, input: Record<string, unknown>, text: string, userText?: () => string[]): void {
		const src = untrustedSource(tool, input, cwd, e, { ...st.settings.provenance, originOwner: originOwnerOf(readText(path.join(cwd, ".git", "config"))) });
		if (!src) return;
		for (const t of userText?.() ?? []) mon.noteKnown(t);
		mon.noteUntrusted(src, text);
	}

	/** Rebuild the monitor from the branch, so resume and fork keep what the session read. */
	function replayBranch(ctx: ExtensionContext, st: RuleStore, mon: TraceMonitor, e: Env): void {
		let branch: unknown[] = [];
		try {
			branch = ctx.sessionManager.getBranch();
		} catch {
			return;
		}
		const calls = new Map<string, { name: string; input: Record<string, unknown> }>();
		for (const raw of branch) {
			// One malformed or hostile entry must not stop the rest, nor session_start's box set-up after it (review F7).
			try {
				replayEntry(raw);
			} catch {
				/* skipped */
			}
		}
		function replayEntry(raw: unknown): void {
			const entry = raw as { type?: string; customType?: string; data?: StateEntry; message?: { role?: string; content?: unknown; toolCallId?: string; isError?: boolean } };
			if (entry.type === "custom" && entry.customType === STATE_TYPE && entry.data) {
				if ("clear" in entry.data) mon.reset();
				else if ("egress" in entry.data) mon.allowEgress(entry.data.egress);
				else mon.vouch(entry.data.vouch);
				return;
			}
			const m = entry.type === "message" ? entry.message : undefined;
			if (!m) return;
			if (m.role === "user") mon.noteKnown(textOf(m.content));
			if (m.role === "assistant" && Array.isArray(m.content)) {
				for (const b of m.content as { type?: string; id?: string; name?: string; arguments?: Record<string, unknown> }[]) {
					if (b?.type === "toolCall" && b.id && b.name) calls.set(b.id, { name: b.name, input: b.arguments ?? {} });
				}
			}
			if (m.role === "toolResult" && m.toolCallId) {
				const call = calls.get(m.toolCallId);
				const text = textOf(m.content);
				if (!call || (m.isError && blockedText(text))) return;
				// A reader pi-guard refused read nothing (SPEC-boundary V35).
				if (READER_TOOLS.has(call.name) && m.isError && text.startsWith("■ refused by pi-guard")) return;
				if (call.name === "read" && typeof call.input.path === "string") mon.observe({ tool: "read", path: resolveToolPath(call.input.path, ctx.cwd, e.home) ?? undefined });
				else if (READER_TOOLS.has(call.name)) {
					// Its root, and for grep every file its result names: a session written before T21 holds unfiltered lines.
					const root = readerRoot(call.input, ctx.cwd, e.home);
					mon.observe({ tool: call.name, path: root });
					if (call.name === "grep" && root) withPathCache(() => grepHits(text, root).forEach((p) => mon.observe({ tool: "grep", path: p }, false)));
				} else if (call.name === "bash" && typeof call.input.command === "string") {
					mon.observe({ tool: "bash", parsed: parseCommand(call.input.command, ctx.cwd, e) });
				} else mon.observe({ tool: call.name });
				mon.noteKnown(JSON.stringify(call.input));
				if (GATED_TOOLS.has(call.name)) mon.noteWrote(m.toolCallId, observationOf(call.name, call.input, ctx.cwd, e));
				observeResult(st, mon, e, ctx.cwd, call.name, call.input, text);
			}
		}
	}

	function setup(ctx: ExtensionContext): { store: RuleStore; monitor: TraceMonitor; env: Env } {
		if (!store || !monitor || !env || env.root !== ctx.cwd) {
			env = { root: ctx.cwd, home, cdpath: !!process.env.CDPATH, written: new Set(), worktrees: worktreesOf(ctx.cwd), pathDirs: pathDirsOf(process.env.PATH, home), trustedDirs: (e) => folders.list(e) };
			lastPath = process.env.PATH;
			// Gemini review of P1.2, finding 6: a new env mid-session (ctx.cwd changed) keeps the session's folders.
			if (sessionBoundary && boxDeps.backend?.name === "seatbelt") env.boundaryFolders = env.roots = folderSpellings(sessionBoundary, env);
			store = new RuleStore({
				env,
				globalDir: path.join(home, ".pi", "agent", "pi-guard"),
				projectFile: path.join(ctx.cwd, ".pi", "pi-guard.json"),
				trusted: () => ctx.isProjectTrusted(),
				configFile: CONFIG_FILE,
			});
			store.load();
			monitor = new TraceMonitor(env);
			if (ctx.hasUI) for (const w of store.warnings) ctx.ui.notify(`pi-guard: ${w}`, "warning");
		}
		if (lastPath !== process.env.PATH) {
			env.pathDirs = pathDirsOf(process.env.PATH, home);
			lastPath = process.env.PATH;
		}
		// The volume's tmp and cache dirs are scratch to the taint logic, as /tmp is: a boxed run may leave files there.
		if (box.scratch) {
			env.scratch = undefined;
			env.scratch = [...new Set([...scratchRoots(env), box.scratch.tmp, box.scratch.cache])];
		}
		env.gnupgHome = process.env.GNUPGHOME;
		env.xdgConfigHome = process.env.XDG_CONFIG_HOME;
		return { store, monitor, env };
	}

	function thresholds(st: RuleStore): Thresholds {
		const t = st.settings.thresholds;
		return { allowMin: t?.allowMin ?? DEFAULT_THRESHOLDS.allowMin, denyMin: t?.denyMin ?? DEFAULT_THRESHOLDS.denyMin };
	}

	function refreshStatus(ctx: ExtensionContext): void {
		if (!ctx.hasUI) return;
		const lo = leftoverText();
		const s = statusText(counters, Boolean(monitor?.taint), ctx.ui.theme, paused, box.jobs.count() || lo ? { mine: box.jobs.count(), ...(lo ? { leftovers: lo } : {}) } : undefined);
		ctx.ui.setStatus("pi-guard", box.note ? `${s}  ${ctx.ui.theme.fg("warning", box.note)}` : s);
	}

	function classifierFor(ctx: ExtensionContext, st: RuleStore): ClassifyFn | undefined {
		const [provider, ...rest] = (st.settings.model ?? DEFAULT_MODEL).split("/");
		const model = ctx.modelRegistry.findOfType("classifier", provider, rest.join("/"));
		if (!model) return undefined;
		return (state, questions, signal) =>
			ctx.modelRegistry.classify(model, { state: state as never, questions: questions as never }, { signal }) as ReturnType<ClassifyFn>;
	}

	function canonicalDisplayEnv(e: Env): Env {
		return { ...e, root: physical(e.root) ?? e.root, home: physical(e.home) ?? e.home };
	}

	function activeScriptsSet(): Set<string> {
		const out = new Set<string>();
		for (const paths of activeScriptRuns.values()) {
			for (const p of paths) out.add(p);
		}
		return out;
	}

	function isNonReadonlyBash(parsed: ParseResult | undefined, e: Env): boolean {
		if (!parsed || !parsed.ok) return true;
		return parsed.commands.some((c) => c.dynamic || (!onlySetsDir(c) && !tagsOf(c, e).has("readonly")));
	}

	function scriptRunPaths(entries: readonly Pick<ScriptEntry, "path" | "invocationPath">[]): Set<string> {
		const out = new Set<string>();
		for (const entry of entries) {
			out.add(entry.path);
			if (entry.invocationPath !== undefined) out.add(entry.invocationPath);
		}
		return out;
	}

	function formatScriptLine(entry: ScriptEntry, e: Env): string {
		const displayEnv = canonicalDisplayEnv(e);
		const disk = inspectScriptEntry(entry, e);
		const scope = entry.source ?? entry.scope;
		const runner = entry.runner ?? "direct";
		const p = tildePath(entry.invocationPath ?? entry.path, displayEnv);
		const argsMode = entry.allowArgs ? "any args" : entry.exactArgs?.length ? `exact args (${entry.exactArgs.join(" ")})` : "exact args";
		const hits = entry.hits ?? 0;
		const status =
			disk.status === "changed" && disk.actualSha256
				? `changed (now ${shortHash(disk.actualSha256)})`
				: disk.status === "unverifiable" && disk.reason
					? `unverifiable (${disk.reason})`
					: disk.status;
		return `[${scope}] ${runner} ${p} [${shortHash(entry.sha256)}] · ${argsMode} · ${hits}× · ${status}`;
	}

	/** I.admit (T23 P2.5): the admit list, built again only when a load or reload replaced the settings entries. */
	let admitCache: { from: readonly AdmitEntry[] | undefined; list: readonly AdmitEntry[] } | undefined;
	function admitListOf(st: RuleStore): readonly AdmitEntry[] {
		const from = st.settings.admit;
		if (!admitCache || admitCache.from !== from) admitCache = { from, list: admitList(from, path.join(home, ".pi", "agent")) };
		return admitCache.list;
	}

	/** V36 (T23 P2.5): the loaded tools an admit entry admits, for the boundary view and /guard admit. */
	function toolsView(): string[] {
		const list = store ? admitListOf(store) : admitList(undefined, path.join(home, ".pi", "agent"));
		let all: ToolIdentity[];
		try {
			all = pi.getAllTools() as ToolIdentity[];
		} catch {
			return [];
		}
		return all.flatMap((t) => {
			const e = admittedBy(t.name, t, list);
			return e ? [`${t.name} from ${e.pkg ?? toolSource(t)} (${e.role})`] : [];
		});
	}

	/** Outside the TUI (RPC): a plain select with the same choices. */
	/** pi's registry entry for a tool name, or undefined (unknown name, or a pi without getAllTools: refused, I.admit). */
	function toolIdentity(name: string): ToolIdentity | undefined {
		try {
			return pi.getAllTools().find((t) => t.name === name);
		} catch {
			return undefined;
		}
	}

	async function selectFallback(ctx: ExtensionContext, label: string, d: Decision, plan: OfferPlan, e: Env, folder?: TrustedDir, note?: string): Promise<AskResult> {
		const displayEnv = canonicalDisplayEnv(e);
		const options = ["Allow once"];
		const byLabel = new Map<string, AskResult>();
		for (const where of ["session", "project", "global"] as Where[]) {
			const what = defaultWhat(plan, where);
			const o = plan.options.find((x) => x.where === where && x.what === what);
			if (o && what) {
				const text = `${where === "session" ? "This session" : `Always (${where})`}: ${o.rules.map((r) => describe(r)).join(" + ")}`;
				options.push(text);
				byLabel.set(text, { kind: "save", where, what });
				continue;
			}
			const scriptOpts = (plan.scriptOptions ?? []).filter((x) => x.where === where);
			for (const so of scriptOpts) {
				const desc = so.entries.map((entry) => `${describeScript(entry, displayEnv)} [${shortHash(entry.sha256)}]`).join(" + ");
				const modeLabel = so.what === "script-args" ? " (any args)" : "";
				const text = `${where === "session" ? "This session" : `Always (${where})`}${modeLabel}: allow script ${desc}`;
				options.push(text);
				byLabel.set(text, { kind: "save-script", where, what: so.what });
			}
		}
		if (folder) {
			const text = `Trust folder — ${folderScope(folder)}`;
			options.push(text);
			byLabel.set(text, { kind: "folder", dir: folder });
		}
		options.push("Deny");
		// Gemini review of P1.2, finding 14: the card without a TUI says what a yes does too (V34, G21).
		const choice = await ctx.ui.select(`pi-guard: ${label}\n\n${d.reason}${note ? `\n${note}` : ""}`, options);
		if (choice === "Allow once") return { kind: "once" };
		if (choice === undefined) return { kind: "deny", cancelled: true };
		return byLabel.get(choice) || { kind: "deny" };
	}

	/** Ask the user. Returns whether to allow, the transcript tag, the choice and how long the card was open. */
	async function ask(
		ctx: ExtensionContext,
		tool: string,
		label: string,
		d: Decision,
		st: RuleStore,
		mon: TraceMonitor,
		e: Env,
		/** Why a call the policy allowed still gets a card; no rule may be offered, it is approved one at a time. */
		noOffers?: string,
		/** Spec §6: lines about the wall this command hit in the sandbox. */
		wallNote?: string[],
		/** Spec §6: that wall was a network wall. */
		netWall?: boolean,
		/** Why an asked call could not run in the sandbox. */
		boxRefusal?: string,
		/** SPEC-boundary V34 (T22): a yes runs the call in the sandbox. */
		boxOnYes?: boolean,
	): Promise<{ allowed: boolean; tag?: string; user: UserChoice; askMs: number; blockReason?: string; verifiedScriptPaths?: string[]; keeps?: Keep[] }> {
		const rules = st.all().map((r) => r.rule);
		const tainted = d.stage === "monitor";
		const offerEnv = mon.fileTrustEnv(e);
		const savedScripts = st.allScripts();
		const plan: OfferPlan = tainted
			? { uncovered: [], options: [] }
			: noOffers
				? { uncovered: [], options: [], reason: `${noOffers}, so it is approved one call at a time` }
				: d.stage === "provenance"
					? { uncovered: [], options: [], reason: "it uses text a third party wrote, so it is approved one call at a time" }
					: planOffers(d.subjects, d.parsed, rules, offerEnv, ctx.isProjectTrusted(), {
							scripts: savedScripts,
							scriptMatches: d.scriptMatches,
							pendingMutations,
							detachedWriterTainted,
						});
		const [subject] = d.subjects;
		const file = subject && subject.tool !== "bash" && !tainted && !d.provenance && d.envelopeReason !== "a saved ask rule matches" ? subject.path : undefined;
		const parent = mon.mayUseFolderTrust && file && !inProject(file, e) ? trustedDir(path.dirname(file), e) : undefined;
		const folder = parent && file && trustedFile(file, parent, e) ? parent : undefined;
		const target = mon.taint && (tainted || !d.state) ? reviewTarget(d.subjects, d.parsed, e, label) : undefined;
		const commitPatch = target?.kind === "commit" && !d.state ? await readGitDiff(target) : undefined;
		const model = buildAskModel({
			folder,
			tool,
			label,
			cwd: ctx.cwd,
			env: offerEnv,
			decision: commitPatch && hasBinaryPatch(commitPatch) ? { ...d, binaryPatch: true } : d,
			plan,
			saved: st.all(),
			savedScripts,
			shadowingScopes: (scope, targetKey) => st.shadowingScopes(scope, targetKey),
			thresholds: thresholds(st),
			trusted: ctx.isProjectTrusted(),
			taint: mon.taint ? { what: mon.taint, file: mon.taintPath, stepsAgo: mon.stepsSinceTaint() } : undefined,
			egressHost: tainted ? mon.egressHostOf(d.parsed) : undefined,
			pushDiff: tainted ? await pushSummary(target) : undefined,
			wallNote,
			netWall,
			allowedWhy: noOffers,
			boxRefusal,
			boxOnYes,
		});
		const defaults = { project: defaultWhat(plan, "project"), global: defaultWhat(plan, "global"), session: defaultWhat(plan, "session") };
		// Snapshot verifiable scripts displayed on the card so Allow once can reverify them before running (B10, B11).
		const shownScripts: { path: string; invocationPath?: string; sha256: Sha256Digest; runner: string | null }[] = [];
		const addShown = (item: { path: string; invocationPath?: string; sha256: Sha256Digest; runner: string | null }) => {
			if (!shownScripts.some((x) => x.path === item.path && x.invocationPath === item.invocationPath && x.runner === item.runner)) {
				shownScripts.push(item);
			}
		};
		if (plan.scriptOptions?.length) {
			for (const cand of plan.scriptOptions[0].entries) {
				addShown({ path: cand.path, invocationPath: cand.invocationPath, sha256: cand.sha256, runner: cand.runner });
			}
		} else {
			if (d.scriptMatches) {
				for (const sm of d.scriptMatches) {
					if (sm.status === "changed" && sm.target.realPath) {
						addShown({
							path: sm.target.realPath,
							invocationPath: sm.target.invocationPath !== sm.target.realPath ? sm.target.invocationPath : undefined,
							sha256: sm.actualSha256,
							runner: sm.target.runner,
						});
					} else if (sm.status === "allow" && sm.target.realPath) {
						addShown({
							path: sm.target.realPath,
							invocationPath: sm.target.invocationPath !== sm.target.realPath ? sm.target.invocationPath : undefined,
							sha256: sm.sha256,
							runner: sm.target.runner,
						});
					}
				}
			}
		}
		if (plan.scriptTarget) {
			addShown({
				path: plan.scriptTarget.path,
				invocationPath: plan.scriptTarget.invocationPath,
				sha256: plan.scriptTarget.sha256,
				runner: plan.scriptTarget.runner,
			});
		}
		counters.asking++;
		refreshStatus(ctx);
		let r: AskResult | undefined;
		const shown = performance.now();
		/** SPEC-decidable V21: a clear applies only to the history the card showed; a secret read after this keeps the taint. */
		const secretMark = mon.secretReads;
		try {
			if (ctx.mode === "tui") {
				const state = new AskState(model, defaults);
				r = await show<AskResult>(ctx, (w, t) => askScreen(model, state, w, t), (k) => state.handle(k), state, { ...keyClock, reads: (k) => state.reads(k) });
			} else r = await selectFallback(ctx, label, d, plan, offerEnv, folder, model.boxNote);
		} finally {
			counters.asking--;
		}
		const out = { user: userChoice(r), askMs: performance.now() - shown };
		if (!r || r.kind === "deny") return { ...out, allowed: false };
		// SPEC-decidable V21: from here on, what the answer keeps is staged, checked now and written in one step once the
		// call has run (tool_result); a call that does not run keeps nothing.
		if (r.kind === "folder") {
			const current = setup(ctx);
			const ruled = current.store.all().some(({ rule }) => rule.effect !== "allow" && matches(rule, subject, current.env));
			const dir = r.dir;
			if (current.monitor !== mon || !mon.mayUseFolderTrust || ruled || !file ||
				!trustedFile(file, dir, current.env) || trustedDir(dir.path, current.env)?.path !== dir.path) {
				ctx.ui.notify(folderTrustRefusal(current.env) ?? "pi-guard: folder trust could not be saved for this file. The call was blocked.", "warning");
				return { ...out, allowed: false };
			}
			const fenv = current.env;
			const grant: Keep = {
				what: `folder ${folderScope(dir)}`,
				write: () => (!mon.mayUseFolderTrust ? { ok: false, reason: "the session read a secret or third-party content since the card" } : folders.grant(dir, fenv) ? { ok: true } : { ok: false, reason: "folder trust could not be saved" }),
			};
			return { ...out, allowed: true, tag: "you · trusted folder", keeps: [grant] };
		}
		if (r.kind === "egress") {
			const host = r.host;
			const egress: Keep = {
				what: `egress ${host} (session)`,
				write: () => {
					mon.allowEgress(host);
					pi.appendEntry<StateEntry>(STATE_TYPE, { egress: host });
					return { ok: true };
				},
			};
			return { ...out, allowed: true, tag: `you · ${host} this session`, keeps: [egress] };
		}
		if (r.kind === "clear") {
			const clear: Keep = {
				what: "clear secret taint",
				write: () => {
					if (!mon.clearIfNoReadSince(secretMark)) return { ok: false, reason: "a secret was read after the card was shown; the session stays marked" };
					pi.appendEntry<StateEntry>(STATE_TYPE, { clear: "secret" });
					return { ok: true };
				},
			};
			return { ...out, allowed: true, tag: "you · once", keeps: [clear] };
		}
		const keeps: Keep[] = [];
		if (d.provenance) {
			// The user checked this value: later calls with it are judged by the rules again.
			const arg = d.provenance.arg;
			keeps.push({
				what: `vouch ${arg}`,
				write: () => {
					mon.vouch(arg);
					pi.appendEntry<StateEntry>(STATE_TYPE, { vouch: arg });
					return { ok: true };
				},
			});
		}
		if (r.kind === "save-script") {
			const { where, what } = r;
			const so = plan.scriptOptions?.find((x) => x.where === where && x.what === what);
			if (!so || so.entries.length === 0) {
				ctx.ui.notify("pi-guard: script allowlist option is no longer valid; the call was blocked.", "warning");
				return { ...out, allowed: false, blockReason: "pi-guard: script allowlist option is no longer valid" };
			}
			// Atomic pre-validation across every target in the offer before mutating the store (V5).
			for (const [i, cand] of so.entries.entries()) {
				const subj = so.targets[i];
				const hashed = hashScript(cand.path, { requireExecutableShebang: cand.runner === null });
				if (!hashed.ok || hashed.sha256 !== cand.sha256) {
					const why = !hashed.ok ? hashed.reason : `checksum changed (${shortHash(cand.sha256)} -> ${shortHash(hashed.sha256)})`;
					ctx.ui.notify(`pi-guard: script verification failed after approval (${why}); the call was blocked.`, "warning");
					return { ...out, allowed: false, blockReason: `pi-guard: script changed or became unverifiable while the approval card was open (${why})` };
				}
				const prep = prepareScriptSave(where as ScriptScope, cand, subj, offerEnv);
				if (!prep.entry) {
					const why = prep.reason ?? "script verification failed";
					ctx.ui.notify(`pi-guard: script verification failed after approval (${why}); the call was blocked.`, "warning");
					return { ...out, allowed: false, blockReason: `pi-guard: script changed or became unverifiable while the approval card was open (${why})` };
				}
				const { scope: _sc, ...asCand } = prep.entry;
				if (!scriptContains(cand, asCand)) {
					ctx.ui.notify("pi-guard: script allowlist did not match what was approved; the call was blocked.", "warning");
					return { ...out, allowed: false, blockReason: "pi-guard: script allowlist failed S2 verification after approval" };
				}
			}
			for (const [i, cand] of so.entries.entries()) {
				const subj = so.targets[i];
				keeps.push({
					what: `${where}: script ${describeScript(cand, offerEnv)} [${shortHash(cand.sha256)}]`,
					write: () => {
						// Re-hashed here: the pin is written only if the file is still the one the card showed.
						const res = st.saveScript(where as ScriptScope, cand, cand, subj, label);
						for (const w of res.warnings) ctx.ui.notify(`pi-guard: ${w}`, "info");
						if (!res.ok) return { ok: false, reason: res.reason ?? "not saved" };
						const saved = res.saved;
						return saved ? { ok: true, undo: () => void st.removeScript(saved) } : { ok: true };
					},
				});
			}
			return { ...out, allowed: true, tag: allowTag(d, st.all(), { where, script: true }), verifiedScriptPaths: [...scriptRunPaths(so.entries)], keeps };
		}
		if (r.kind === "save") {
			const { where, what } = r;
			const o = plan.options.find((x) => x.where === where && x.what === what);
			for (const [i, rule] of (o?.rules ?? []).entries()) {
				const c0 = plan.uncovered[i];
				keeps.push({
					what: `${where}: ${describe(rule)}`,
					write: () => {
						// The shown rule is G; the saved rule must be contained in it (S2).
						const res = st.save(where as Scope, rule, rule, c0, label);
						for (const w of res.warnings) ctx.ui.notify(`pi-guard: ${w}`, "info");
						if (!res.ok) return { ok: false, reason: res.reason ?? "not saved" };
						const saved = res.saved;
						return saved ? { ok: true, undo: () => void st.remove(saved) } : { ok: true };
					},
				});
			}
			return { ...out, allowed: true, tag: allowTag(d, st.all(), { where }), keeps };
		}
		// Allow once: reverify any displayed script digest and invocation identity before running (B10, B11).
		if (shownScripts.length > 0) {
			for (const snap of shownScripts) {
				if (snap.invocationPath !== undefined && physical(snap.invocationPath) !== snap.path) {
					const why = `symlink ${snap.invocationPath} retargeted while approval card was open`;
					ctx.ui.notify(`pi-guard: script verification failed after approval (${why}); the call was blocked.`, "warning");
					return { ...out, allowed: false, blockReason: `pi-guard: script changed or became unverifiable while the approval card was open (${why})` };
				}
				const hashed = hashScript(snap.path, { requireExecutableShebang: snap.runner === null });
				if (!hashed.ok || hashed.sha256 !== snap.sha256) {
					const why = !hashed.ok ? hashed.reason : `checksum changed (${shortHash(snap.sha256)} -> ${shortHash(hashed.sha256)})`;
					ctx.ui.notify(`pi-guard: script verification failed after approval (${why}); the call was blocked.`, "warning");
					return { ...out, allowed: false, blockReason: `pi-guard: script changed or became unverifiable while the approval card was open (${why})` };
				}
			}
			return { ...out, allowed: true, tag: allowTag(d, st.all(), { where: "once" }), verifiedScriptPaths: [...scriptRunPaths(shownScripts)], keeps };
		}
		return { ...out, allowed: true, tag: allowTag(d, st.all(), { where: "once" }), keeps };
	}

	// Spec 2026-12-11 warm-up §D5: a checkpoint still being made in the background stops with the session (its git is
	// killed); run.ts stops it at process exit.
	pi.on("session_shutdown", async (event) => {
		// T24 (I.job, D8): jobs first (the doors' stop would take the markers they are found by). A reload leaves them running
		// for the next start of this session in this pi, which adopts them from the record; the table is cleared either way.
		// Review C1 M1: a door build still running is waited for (bounded), so a reload's jobs it is about to adopt are ended
		// here, not left running after a quit.
		await Promise.race([jobsPrep, new Promise<void>((r) => setTimeout(r, 15_000).unref?.())]);
		let keepMarkers = false;
		if ((event as { reason?: string }).reason === "reload") {
			saveJobRecord();
			keepMarkers = jobAt !== undefined;
		} else keepMarkers = !(await endJobs("shutdown")).clean;
		// T23 (D1): the relay also exits on its own when pi's end of its stdin closes (rpc mode may skip this event).
		stopDoors({ keepMarkers });
		forgetJobPlaces();
		box.warming?.abort();
		// Gemini review G10: the box-cost probe's children stop with the session, and it logs nothing after it.
		box.generation++;
		box.probe?.abort();
	});

	pi.on("before_agent_start", async (event, ctx) => {
		// T22 (Open question 15): a once answer no boxed run used is dropped when the next agent turn begins, with or without
		// prompt guidelines (Gemini review of P1.3, finding 11).
		box.dropOnce();
		const guidelines = event.systemPromptOptions?.promptGuidelines;
		if (!Array.isArray(guidelines)) return;
		// I.boundary: the boundary goes into the prompt also when paused, so the prompt never hides that the guard is off.
		const held = heldBoundary();
		const boundaryText = held && boundaryPrompt(withJobs(held, ctx));
		if (boundaryText && !guidelines.includes(boundaryText)) guidelines.push(boundaryText);
		if (paused) return;
		const { store: st } = setup(ctx);
		if (st.settings.suggestScripts === false) return;
		if (!guidelines.includes(SCRIPT_GUIDELINE)) guidelines.push(SCRIPT_GUIDELINE);
	});

	pi.on("session_start", async (_event, ctx) => {
		store = undefined;
		paused = false;
		pendingMutations.clear();
		activeScriptRuns.clear();
		staged.clear();
		answered.clear();
		detachedWriterTainted = false;
		askedInline.clear();
		suggester.reset();
		counters.auto = counters.asking = counters.blocked = 0;
		uiCtx = ctx;
		// T24 (D8): jobs of an earlier session of this pi that never got its session_shutdown end now, before the doors stop.
		const ended = jobAt ? await endJobs("switch") : { clean: true };
		box.reset();
		stopDoors({ keepMarkers: !ended.clean });
		forgetJobPlaces();
		// Gemini review of P1.3, finding 7: nothing of the last session reaches this one. setup() copies the held boundary's
		// folders into a new env when the backend is Seatbelt, and a card of the last session is never this one's answer.
		sessionBoundary = undefined;
		boxDeps.backend = undefined;
		pendingCards.clear();
		// Codex P2.4 #2: a socket card of the last session never answers this one.
		pendingSockets.clear();
		cardChain = Promise.resolve();
		// P1.1 review finding 2: the box set-up below changes box state only while this session is the current one.
		const generation = box.generation;
		// T24 (review G1 F4.5): the pending walks wait for the door build's job set-up (adopt, leftovers, sweep), if any.
		let prepDone = () => {};
		jobsPrep = new Promise<void>((r) => (prepDone = r));
		// Gemini review 2, G2-3: a call of the old session that ends now is not this session's to log or observe.
		ran.clear();
		sweepBox(boxDir);
		resetSecretScans();
		const { store: st, monitor: mon, env: e } = setup(ctx);
		replayBranch(ctx, st, mon, e);
		boundarySeen = new Set();
		// Built below, after the box set-up; until then no value of the last session shows.
		sessionBoundary = undefined;
		try {
			const logged = logEntries(ctx.sessionManager.getBranch());
			// Box what follows lasts for the session: a resumed or forked branch that holds a boxed run stays tainted.
			box.tainted = logged.some((x) => x.stage === "box");
			// I.shadow (T21): what the branch already crossed is carded once; a refused secret read's failure is not logged, so it counts as not carded.
			for (const x of logged) {
				try {
					if (x.boundary) boundarySeen = cardsFor(x.boundary.crossings, boundarySeen, NO_STANDING, false).seen;
				} catch {
					/* a malformed entry: the shadow is log only (review F7) */
				}
			}
		} catch {
			// A log that cannot be read may hold a boxed run: what follows follows the box (review F7).
			box.tainted = true;
		}
		boxDeps.backend = undefined;
		if (st.settings.sandbox === "on") {
			box.configured = true;
			const backend = opts.box ?? pickBackend(process.platform, home);
			boxDeps.backend = backend;
			if (!backend) box.note = "box off: no sandbox on this system";
			else {
				box.enabled = true;
				// The walks a dead session left and the volume do not depend on each other.
				box.ready = backend.name === "seatbelt"
					? Promise.all([finishWalks(ctx, generation), attachScratch(ctx, generation)]).then(([, ok]) => ok && selfTest(ctx, backend, setup(ctx).env, generation))
					: selfTest(ctx, backend, e, generation);
				// T23 (I.door): Seatbelt only; built in the background, so session_start does not wait for the compiler.
				if (backend.name === "seatbelt" && !opts.door?.off) startDoors(ctx, e, generation, prepDone);
			}
		}
		if (!(boxDeps.backend?.name === "seatbelt" && !opts.door?.off)) prepDone();
		// After the box set-up, so the view says when no call runs in the box, and so a repo pi-guard cannot read never
		// stops the box from being set up (Gemini review of P1.1, G-P1.1-3).
		// Open question 5 (G18): the old saved box grants, filtered by the never lists, personOnly and the git-control rule.
		legacyExact = [];
		try {
			// Gemini review of P1.3, finding 18: grants are saved under the run's real root; a start folder may be spelled through a link.
			legacyExact = [...new Set([...new Set(sessionFolders(e).flatMap((r) => [r, physical(r) ?? r]))].flatMap((root) => {
				const grants = st.boxGrants(root);
				// gitControlPaths runs git: only for a root that has old grants (most have none).
				const control = grants.length ? gitControlPaths(root, e) : [];
				return grants.filter((p) => personOnly(p, e) === undefined && neverListEntry(p, e) === undefined && !control.some((c) => within(p, c)));
			}))];
		} catch {
			legacyExact = [];
		}
		try {
			sessionBoundary = buildBoundary(e, { paused, exact: legacyExact, doors: doorView, tools: toolsView() });
		} catch (err) {
			sessionBoundary = buildBoundary(e, { paused, live: [], exact: legacyExact, doors: doorView, tools: toolsView() });
			if (ctx.hasUI) ctx.ui.notify(`pi-guard: the repo's worktrees could not be read (${err instanceof Error ? err.message : String(err)}); the boundary lists only the folder pi started in.`, "warning");
		}
		// I.keep, V21 (P1.4): a resumed or forked branch gets its session answers and refusals back (only those on its branch,
		// and only those answered with pi started in this folder), each answer put through its card's check again (replayable:
		// the session file can be edited outside the box). Refusals now, so a key refused on the branch is never granted.
		if (boxDeps.backend?.name === "seatbelt") {
			let answers: ReturnType<typeof answerEntries> = [];
			try {
				const here = physical(e.root) ?? e.root;
				answers = answerEntries(ctx.sessionManager.getBranch()).filter((a) => a.root === here);
			} catch {
				answers = [];
			}
			for (const a of answers) if (a.scope === "refused") box.refuse(a.key);
			// Gemini review of P1.4, finding 3: answers grant only once the box has set up (scratch volume, self-test over the
			// start folders), so a box that fails leaves no resumed folder in the file tools' boundary. Folders first, then the
			// exact paths against the boundary holding them (finding 7).
			const gitPathsOf = new Map<string, string[]>();
			const control = (root: string, env: Env) => gitPathsOf.get(root) ?? (gitPathsOf.set(root, gitControlPaths(root, env)).get(root) as string[]);
			const replay = (kind: "folder" | "protected" | "socket") => {
				const refusals = [...box.refusals];
				withPathCache(() => {
					for (const a of answers) {
						if (a.kind !== kind || a.scope !== "session" || box.refused(a.key) || box.answers.has(a.key)) continue;
						try {
							// T23 P2.4 (review F14a): a socket answer only when its card would offer the session answer now.
							if (a.kind === "socket") {
								if (replayableSocket(a, e, doorPenv())) box.answer({ key: a.key, scope: "session", kind: "socket", path: a.path, undo: false });
								continue;
							}
							const grant = replayable({ key: a.key, kind: a.kind, path: a.path }, sessionBoundary as Boundary, e, refusals, control);
							if (grant) box.answer({ key: a.key, scope: "session", kind: a.kind, path: a.path, undo: grant.undo });
						} catch {
							/* a check that throws grants nothing (review F7) */
						}
					}
				});
				if (box.answers.size) rebuildBoundary(e);
			};
			// T23 P2.2 (Open question 23, review F14a): door answers on the branch: refusals now; session answers once the box is
			// up, each re-checked (replayableDoorAnswer: a hand-edited entry naming -o ProxyCommand or a bad host is dropped).
			let doorAnswers: DoorAnswerEntry[] = [];
			try {
				const here = physical(e.root) ?? e.root;
				doorAnswers = doorAnswerEntries(ctx.sessionManager.getBranch()).filter((a) => a.root === here);
			} catch {
				doorAnswers = [];
			}
			for (const a of doorAnswers) if (a.scope === "refused") box.refuse(a.key);
			// Review P2.2 F13: a session with no person present gets no door answer back (none could run without one anyway).
			if (ctx.hasUI && doorAnswers.some((a) => a.scope === "session"))
				void box.ready
					.then((ok) => {
						if (!ok || !box.enabled || box.generation !== generation) return;
						for (const a of doorAnswers) {
							if (a.scope !== "session" || a.kind === "other" || box.refused(a.key)) continue;
							const ans = a.kind === "builtin" ? { key: a.key, kind: a.kind, argv: a.argv, ...(a.where !== undefined ? { where: a.where } : {}) } : { key: a.key, kind: a.kind, machine: a.machine };
							if (replayableDoorAnswer(ans)) box.doorAnswer(ans);
						}
						setMachineView();
					})
					.catch(() => undefined);
			if (answers.some((a) => a.scope === "session"))
				void box.ready
					.then((ok) => {
						if (!ok || !box.enabled || box.generation !== generation) return;
						const before = box.answers.size;
						replay("folder");
						replay("protected");
						// Review P2.2 F13: a session with no person present gets no socket answer back.
						if (ctx.hasUI) replay("socket");
						// Codex P2.4 #10: the start notice went out before this replay; what it restored is announced now, before any
						// run (runs wait on box.ready after this).
						const now = heldBoundary();
						if (ctx.hasUI && now && box.answers.size > before) ctx.ui.notify(["pi-guard: restored from this session's answers:", ...boundaryLines(now)].join("\n"), "info");
					})
					.catch(() => undefined);
		}
		const held = heldBoundary() as Boundary;
		// T22 (V35, I.boundary): on Seatbelt the box and the file tools take the session's folders from this value only. Set
		// every session: the env lives on across sessions in the same folder, and a session without Seatbelt holds none.
		e.boundaryFolders = boxDeps.backend?.name === "seatbelt" ? folderSpellings(held, e) : undefined;
		if (e.boundaryFolders) e.roots = e.boundaryFolders;
		try {
			pi.appendEntry(LOG_TYPE, { type: "boundary", folders: held.folders, off: held.off, at: new Date().toISOString() } satisfies BoundaryEntry);
		} catch {
			// The entry is a record only: the view and the status still show.
		}
		if (ctx.hasUI) ctx.ui.notify(boundaryLines(withJobs(held)).join("\n"), "info");
		// SPEC-boundary I.never (T22, G15): a settings file pi-guard cannot read leaves the paths pi loads code from off the list.
		const piCodeWarning = piCodePaths(e).warning;
		if (piCodeWarning && ctx.hasUI) ctx.ui.notify(piCodeWarning, "warning");
		refreshStatus(ctx);
	});

	pi.on("turn_start", async () => {
		box.newTurn();
		// Left over from a batch whose calls never reached their end: they did not run, so nothing is kept (V21).
		staged.clear();
	});

	/** Every call pi ends emits this, also one another extension blocked: it leaves the in-flight set. */
	pi.on("tool_execution_end", async (event) => {
		const run = box.boxed.get(event.toolCallId);
		// An allowed gated call that ends without a tool_result never ran to its end: started (durationMs) and stopped, or
		// not started. A boxed run still waiting for its go-file never started, whatever pi timed (SPEC-decidable V22).
		if (ran.delete(event.toolCallId) && GATED_TOOLS.has(event.toolName)) {
			const started = (event as { durationMs?: number }).durationMs !== undefined && !(run?.waits && !run.released);
			pi.appendEntry(LOG_TYPE, runEndEntry(event.toolCallId, started ? "aborted" : "not-run"));
		}
		// SPEC-decidable V21: no result, no run to its end: what its card would have kept is dropped.
		staged.delete(event.toolCallId);
		pendingMutations.delete(event.toolCallId);
		activeScriptRuns.delete(event.toolCallId);
		askedInline.delete(event.toolCallId);
		if (run) {
			doorRuns.delete(run.runId);
			doorServer?.abortRun(run.runId);
			// Ended without a tool_result (Esc). T24 (review G1 F5.3): a job it forked is scanned before its files go, and listed.
			box.boxed.delete(event.toolCallId);
			// Review C1 H6: a session that started during the scan logs and saves nothing of the old one's call.
			const generation = box.generation;
			const job = await abortBox(boxDeps, run, (m) => uiCtx?.hasUI && uiCtx.ui.notify(m, "warning"));
			if (job && box.generation === generation) {
				logJob("start", job, "the call was stopped (Esc) after it started the job");
				saveJobRecord();
				if (uiCtx) refreshStatus(uiCtx);
			}
		}
		await box.finished(event.toolCallId);
	});

	/**
	 * SPEC-boundary I.job (T24, D7): at every tool_result while the session has a job, one scan and each job's walk over
	 * its window. Paths an approved edit or write wrote in that window may change; what the walks did is one line on this
	 * result, and logged. Runs whatever /guard off or the relay say (review G1 F5.3).
	 */
	/** Review C1 M6: one job check at a time (two results never walk the same jobs' files at once). */
	let jobCheckChain: Promise<void> = Promise.resolve();
	async function jobChecksAt(event: { toolCallId: string; toolName: string; input: unknown; isError?: boolean }, ctx: ExtensionContext, exact: readonly string[] = []): Promise<string | undefined> {
		// T24 P3.2 (review G1 F10.2): a door job that could not run is told at the next result of any tool.
		const notices = pendingJobNotices.splice(0);
		if (!box.jobs.count() || !jobRunner) return notices.length ? notices.join("\n") : undefined;
		const input = (event.input ?? {}) as Record<string, unknown>;
		const p = (event.toolName === "edit" || event.toolName === "write") && !event.isError && typeof input.path === "string" ? resolveToolPath(input.path, ctx.cwd, home) : undefined;
		// Review C1 M5: the exact paths a boxed call was granted (a session answer given after the job started among them).
		const written = [...new Set([...(p ? [p] : []), ...exact])];
		const generation = box.generation;
		const before = jobCheckChain;
		let done = () => {};
		jobCheckChain = new Promise<void>((r) => (done = r));
		try {
			await before;
			if (!box.jobs.count() || !jobRunner || box.generation !== generation) return notices.length ? notices.join("\n") : undefined;
			const c = await checkJobs(boxDeps, { written, sessions: sessionMarkers(), warn: (m) => ctx.hasUI && ctx.ui.notify(m, "warning"), starting: doorJobStarting });
			if (box.generation !== generation) return undefined;
			for (const j of c.ended) logJob("end", j, doorJobWhy.get(j.id));
			// Review C1 M9: the record follows every check (a confirmed or grown process list too), not only an ended job.
			saveJobRecord();
			if (c.ended.length) refreshStatus(ctx);
			if (!c.walls.length) return notices.length ? notices.join("\n") : undefined;
			const byJob = new Map<string, string[]>();
			for (const w of c.walls) {
				const m = /^job (\S+): ([\s\S]*)$/.exec(w.kind === "other" ? w.text : "");
				if (m) byJob.set(m[1], [...(byJob.get(m[1]) ?? []), m[2]]);
			}
			try {
				pi.appendEntry(LOG_TYPE, { type: "box-result", toolCallId: event.toolCallId, walls: [], held: [], conflicts: [], tampered: false, jobWalls: c.walls } satisfies BoxResultEntry);
			} catch {}
			return [...notices, ...[...byJob].map(([id, t]) => `pi-guard: while job ${id} ran: ${t.join("; ")}`)].join("\n");
		} finally {
			done();
		}
	}
	/** The job checks' line, last on the result. */
	function withJobLine<R extends { content?: never; structuredContent?: never; details?: never }>(event: { content: unknown }, out: R | undefined, line: string | undefined): R | undefined {
		if (line === undefined) return out;
		const base = (out?.content ?? event.content) as unknown;
		const items = Array.isArray(base) ? (base as { type?: string; text?: string }[]) : [];
		const last = items.at(-1);
		const sep = last?.type === "text" && last.text && !last.text.endsWith("\n") ? "\n" : "";
		return { ...(out ?? ({} as R)), content: [...items, { type: "text", text: sep + line }] as never };
	}

	pi.on("tool_result", async (event, ctx) => {
		pendingMutations.delete(event.toolCallId);
		activeScriptRuns.delete(event.toolCallId);
		const wasAskedInline = askedInline.delete(event.toolCallId);
		const allowedGated = ran.has(event.toolCallId) && GATED_TOOLS.has(event.toolName);
		// Gemini review 2, G2-3: a session reset during one of the awaits below makes this result stale: it logs nothing,
		// starts no probe and feeds no monitor of the new session.
		const generation = box.generation;
		const stale = () => box.generation !== generation;
		const input = event.input as Record<string, unknown>;
		const run = box.boxed.get(event.toolCallId);
		let baseContent: unknown = event.content;
		let out: { content?: never; structuredContent?: never; details?: never } | undefined;
		let resultText: string | undefined;
		let notRun: string | undefined;
		/** SPEC-boundary T21: this result reset the secret scans; its commands, for the box-cost probe. */
		let rescanned = false;
		let hostCommands: SimpleCommand[] | undefined;
		// G10: whether the run was stopped is read before any card is awaited (Esc on an open card is not the run's).
		const runAborted = ctx.signal?.aborted === true;
		if (run) {
			// Restores input.command to the original before the monitor reads it below.
			// T23 (D7): the run is over: a door call naming it now is refused, and its open door card closes.
			doorRuns.delete(run.runId);
			doorServer?.abortRun(run.runId);
			const res = await finishBox(boxDeps, event.toolCallId, run, { input, content: event.content, structuredContent: (event as { structuredContent?: unknown }).structuredContent }, (m) => ctx.hasUI && ctx.ui.notify(m, "warning"));
			// Codex review 2, C9: a run that finished after a session reset logs nothing into the new session.
			if (!res.stale) pi.appendEntry(LOG_TYPE, res.entry);
			// T24 (I.job, V39): the call left a job: logged and written into the job record.
			if (res.job && !res.stale) {
				logJob("start", res.job);
				saveJobRecord();
				refreshStatus(ctx);
			}
			notRun = res.notRun;
			let content = res.content;
			if (!res.stale && !res.notRun) {
				// SPEC-boundary I.wall (T22): on Seatbelt the card shows now, from the walled run's result; elsewhere the walls
				// are recorded as at aeb7e07 and the retry gets today's card.
				if (boxDeps.backend?.name === "seatbelt") {
					const { env: e } = setup(ctx);
					// A card that cannot be built leaves the walls recorded as at aeb7e07 (fail closed to today's retry card).
					const c = await wallCardsAt(event.toolCallId, ctx, e, run, res, stale).catch(() => {
						// Still no host route for a wall no answer opens (main-thread decision on the Gemini review of P1.3).
						if (res.wall) recordWall(box, res.wall, res.wall.rec.walls.filter((w) => finalWall(w, e) === undefined));
						return { text: undefined, cards: [] as WallCardRecord[] };
					});
					if (c.cards.length && !stale()) pi.appendEntry(LOG_TYPE, { type: "wall-card", toolCallId: event.toolCallId, cards: c.cards } satisfies WallCardEntry);
					if (c.text !== undefined) {
						const output = res.output ?? "";
						const sep = output && !output.endsWith("\n") ? "\n" : "";
						content = [...(Array.isArray(event.content) ? event.content : []), { type: "text", text: sep + c.text }, ...(res.job ? [{ type: "text", text: `\n${jobLine(res.job)}` }] : [])];
					}
				} else if (res.wall) recordWall(box, res.wall);
			}
			if (content) {
				baseContent = content;
				out = { content: content as never };
			}
		} else if ((event.toolName === "edit" || event.toolName === "write") && typeof input.path === "string") {
			const p = resolveToolPath(input.path, ctx.cwd, home);
			if (p) forgetSecretScan(p);
		} else if (event.toolName === "bash") {
			// An unboxed bash call may have written any file, a new secret included: the next policy scans again, unless
			// every command was provably read-only (trial 01a2637e: each rescan of a folder of repos cost seconds).
			const { env: e } = setup(ctx);
			const cmds = prepare({ tool: "bash", input }, { env: e, cwd: ctx.cwd }).parsed?.commands;
			hostCommands = cmds;
			if (!cmds?.length || !cmds.every((c) => !c.dynamic && tagsOf(c, e).has("readonly"))) {
				resetSecretScans();
				rescanned = true;
			}
		}
		// SPEC-boundary V35, B29: grep and find results lose their lines from hidden files before the model sees them. An
		// error result (pi-guard's refusal, or pi's own error) names no file's lines and is left as it is (Gemini review G12).
		if ((event.toolName === "grep" || event.toolName === "find") && !run && event.isError !== true) {
			const tool = event.toolName;
			// Codex review 2, C12: the filter and the monitor share one call's path resolutions.
			withPathCache(() => {
				const { monitor: mon, env: e } = setup(ctx);
				let root: string | undefined;
				let shown: string;
				let content: unknown[] | undefined;
				let details: unknown;
				try {
					// Gemini review G1: a root pi-guard cannot resolve is never read against cwd: the result reads as no match.
					root = readerRoot(input, ctx.cwd, e.home);
					if (root === undefined) throw new Error("unresolved reader root");
					const lists = readerLists(e);
					const filtered = filterReaderOutput(tool, textOf(event.content), root, lists, e);
					shown = filtered.text;
					// The session file keeps details, and at the byte cap truncation.content is the unfiltered output: filtered on its own.
					const old = (event as { details?: unknown }).details as { truncation?: { content?: unknown } } | undefined;
					const truncation = old?.truncation;
					const inDetails = truncation && typeof truncation.content === "string" ? filterReaderOutput(tool, truncation.content, root, lists, e) : undefined;
					// A result left with no line reads as no match, details too: pi's no-match result has none (review F5).
					if (filtered.dropped > 0 && shown === NO_MATCH[tool]) details = {};
					else if (inDetails && inDetails.dropped > 0) details = { ...old, truncation: { ...truncation, content: inDetails.text } };
					if (filtered.dropped > 0) {
						const others = Array.isArray(event.content) ? (event.content as { type?: string }[]).filter((b) => b?.type !== "text") : [];
						content = [{ type: "text", text: shown }, ...others];
					}
				} catch {
					// Review F11: a filter that fails shows nothing, as a search that matched nothing; pi would keep the raw text.
					shown = NO_MATCH[tool];
					content = [{ type: "text", text: shown }];
					details = {};
				}
				resultText = shown;
				if (content) baseContent = content;
				if (content || details !== undefined) out = { ...(content ? { content: content as never } : {}), ...(details !== undefined ? { details: details as never } : {}) };
				if (tool === "grep" && root !== undefined) {
					const before = mon.taint;
					try {
						for (const p of grepHits(shown, root)) mon.observe({ tool: "grep", path: p }, false);
					} catch {
						/* nothing more to observe (review F7) */
					}
					if (mon.taint !== before) refreshStatus(ctx);
				}
			});
		}
		// SPEC-decidable V22: a boxed run whose wrapper stopped before its command (deferred checkpoint failed, release
		// failed, gave up waiting) is logged not-run; a run the user stopped (Esc) started and is logged aborted.
		// SPEC-decidable V21: the kept answers of its card are written now, in one step, only when it ran; else dropped.
		const held = staged.get(event.toolCallId);
		staged.delete(event.toolCallId);
		const live = held && setup(ctx);
		// Written into a store or monitor the session no longer uses, a kept answer would be lost, or worse: the old store's
		// persist would rewrite the rules file from its stale list. So it is dropped.
		const keeps = held && live && held.store === live.store && held.monitor === live.monitor ? held.keeps : [];
		if (held && keeps.length === 0 && ctx.hasUI) ctx.ui.notify("pi-guard: the session's rules were set up again while the call ran, so nothing from its approval was kept", "warning");
		if (allowedGated && !stale()) {
			const status = notRun ? "not-run" : runAborted ? "aborted" : "ran";
			const kept = commitKeeps(status, keeps);
			if (ctx.hasUI && kept.failed) ctx.ui.notify(`pi-guard: not saved (${kept.failed.what}: ${kept.failed.reason}); nothing from that answer was kept`, "warning");
			else if (ctx.hasUI && keeps.length && status !== "ran") ctx.ui.notify("pi-guard: the call did not run to its end, so nothing from its approval was kept", "info");
			pi.appendEntry(LOG_TYPE, runEndEntry(event.toolCallId, status, run?.aborted, kept.written));
			if (kept.written.length) refreshStatus(ctx);
		}
		// Review C1 M6: the job checks run before the batch's waiting runs are released (their checkpoint and go-file), so a
		// released run never starts on, or checkpoints, what a job wrote before the job's walk put it right.
		const jobsLine = stale() ? undefined : await jobChecksAt(event, ctx, run && !notRun ? run.policy.allowExact : []);
		await box.finished(event.toolCallId);
		// SPEC-boundary T21: after the call's own work, a sampled host bash call gets the box-cost probe. Not awaited: the
		// result is returned unchanged and on time.
		if (stale()) {
			ran.delete(event.toolCallId);
			return out;
		}
		if (allowedGated && event.toolName === "bash" && !run && !notRun && !ctx.signal?.aborted) sampleBoxCost(event.toolCallId, ctx, hostCommands, rescanned);
		if (!ran.delete(event.toolCallId)) return withJobLine(event, out, jobsLine);
		const { store: st, monitor: mon, env: e } = setup(ctx);
		if (GATED_TOOLS.has(event.toolName)) mon.noteWrote(event.toolCallId, observationOf(event.toolName, input, ctx.cwd, e));
		observeResult(st, mon, e, ctx.cwd, event.toolName, input, resultText ?? textOf(event.content), () => recentUserMessages(ctx, 50));
		if (wasAskedInline && !paused && st.settings.suggestScripts !== false && suggester.recordAskedInline()) {
			const existing = Array.isArray(baseContent) ? baseContent : [];
			const prevText = textOf(existing);
			const sep = prevText && !prevText.endsWith("\n") ? "\n" : "";
			const updatedContent = [...existing, { type: "text", text: `${sep}${inlineResultTip()}` }];
			const structuredContent = (event as { structuredContent?: unknown }).structuredContent;
			out = {
				...(out?.details !== undefined ? { details: out.details } : {}),
				content: updatedContent as never,
				...(structuredContent !== undefined ? { structuredContent: structuredContent as never } : {}),
			};
		}
		return withJobLine(event, out, jobsLine);
	});

	pi.on("tool_call", async (event, ctx) => {
		const { store: st, monitor: mon, env: e } = setup(ctx);
		const input = event.input as Record<string, unknown>;
		// SPEC-decidable I.admit, V23: a call is admitted by the reviewed identity of its tool, or refused. No card, and no
		// answer, /guard off or saved rule changes that. Looked up per call: tools register late (MCP).
		const identity = toolIdentity(event.toolName);
		const admission = admitTool(event.toolName, identity, admitListOf(st));
		if (admission.kind === "refuse") {
			counters.blocked++;
			refreshStatus(ctx);
			pi.appendEntry(
				LOG_TYPE,
				logEntry({
					tool: event.toolName,
					toolCallId: event.toolCallId,
					label: `${event.toolName} ${toolSource(identity)} ${JSON.stringify(input) ?? ""}`,
					d: { decision: "deny", stage: "not-admitted", reason: admission.reason, subjects: [], envelope: false },
					outcome: "block",
					taint: mon.taint,
					ms: 0,
					cwd: ctx.cwd,
					route: "block",
				}),
			);
			return { block: true, reason: `■ refused by pi-guard (tool not admitted): ${admission.reason}.` };
		}
		if (event.toolName === "read") {
			const p = typeof input.path === "string" ? (resolveToolPath(input.path, ctx.cwd, e.home) ?? undefined) : undefined;
			// SPEC-boundary V35, V37 (T22): a path at or under a never-read entry is refused, with the guard on or off. A path
			// pi-guard cannot resolve is refused as grep, find and ls refuse one (Gemini review of P1.3, finding 16).
			const reason = p === undefined ? (typeof input.path === "string" ? unresolvedRefusal("read", input.path) : undefined) : readRefusal(p, readerLists(e), e);
			if (reason) {
				counters.blocked++;
				refreshStatus(ctx);
				pi.appendEntry(
					LOG_TYPE,
					logEntry({
						tool: "read",
						toolCallId: event.toolCallId,
						label: `read ${String(input.path)}`,
						d: { decision: "deny", stage: "never", reason, subjects: [], envelope: false },
						outcome: "block",
						taint: mon.taint,
						ms: 0,
						cwd: ctx.cwd,
						route: "block",
					}),
				);
				return { block: true, reason };
			}
			const before = mon.taint;
			mon.observe({ tool: "read", path: p });
			if (mon.taint !== before) refreshStatus(ctx);
		}
		// SPEC-boundary V35, B29: grep, find and ls follow the hidden list, with the guard on or off, as read's mark does.
		if (READER_TOOLS.has(event.toolName)) {
			const root = readerRoot(input, ctx.cwd, e.home);
			const reason = root === undefined ? unresolvedRefusal(event.toolName as ReaderTool, String(input.path)) : readerRefusal(event.toolName as ReaderTool, root, readerLists(e), e);
			if (reason) {
				counters.blocked++;
				refreshStatus(ctx);
				pi.appendEntry(
					LOG_TYPE,
					logEntry({
						tool: event.toolName,
						toolCallId: event.toolCallId,
						label: `${event.toolName} ${String(input.path ?? ".")}`,
						d: { decision: "deny", stage: "hidden", reason, subjects: [], envelope: false },
						outcome: "block",
						taint: mon.taint,
						ms: 0,
						cwd: ctx.cwd,
						route: "block",
					}),
				);
				return { block: true, reason };
			}
			const before = mon.taint;
			mon.observe({ tool: event.toolName, path: root });
			if (mon.taint !== before) refreshStatus(ctx);
		}
		if (admission.kind === "admit") {
			ran.add(event.toolCallId);
			mon.noteKnown(JSON.stringify(input));
			return undefined;
		}
		const started = performance.now();
		const label = event.toolName === "bash" ? String(input.command ?? "") : `${event.toolName} ${String(input.path ?? "")}`;
		const log: GateLog = {};
		/** What the agent wrote: a boxed call's input.command becomes the wrapper, but the monitor sees the original. */
		const original = { ...input };
		let result: { block: true; reason: string } | undefined;
		try {
			result = await gate(event.toolName, event.toolCallId, input, label, log, ctx, st, mon, e);
			if (!result) {
				ran.add(event.toolCallId);
				box.inflight.add(event.toolCallId);
				if (log.keeps?.length) staged.set(event.toolCallId, { keeps: log.keeps, store: st, monitor: mon });
				if (event.toolName === "edit" || event.toolName === "write") {
					if (typeof original.path === "string") {
						const resolved = resolveToolPath(original.path, ctx.cwd, e.home);
						if (resolved) {
							const parentPhys = physical(path.dirname(resolved));
							const canonicalPath = physical(resolved) ?? (parentPhys ? path.posix.join(parentPhys, path.basename(resolved)) : resolved);
							pendingMutations.set(event.toolCallId, { kind: "file", path: canonicalPath });
						}
					}
				} else if (event.toolName === "bash") {
					const origParsed = log.d?.parsed ?? prepare({ tool: "bash", input: original }, { env: e, cwd: ctx.cwd }).parsed;
					if (isNonReadonlyBash(origParsed, e)) {
						pendingMutations.set(event.toolCallId, { kind: "bash" });
						if (origParsed?.detached === true) detachedWriterTainted = true;
					}
					const activePaths = new Set<string>();
					// SPEC-decidable V26: every allowed pinned script the request runs is active, whichever route allowed it.
					if (log.d) for (const p of scriptRunPaths(lifecycleOf(log.d, e).activeScripts)) activePaths.add(p);
					if (log.verifiedScriptPaths?.length) {
						for (const p of log.verifiedScriptPaths) activePaths.add(p);
					}
					if (activePaths.size > 0) activeScriptRuns.set(event.toolCallId, activePaths);
				}
				mon.noteAllowed(event.toolCallId, observationOf(event.toolName, original, ctx.cwd, e), log.d !== undefined && lifecycleOf(log.d, mon.fileTrustEnv(e)).cardFree);
				mon.noteKnown(JSON.stringify(original));
			}
			return result;
		} catch (err) {
			log.error = String(err);
			throw err;
		} finally {
			const outcome = result || log.error ? "block" : "allow";
			const rid = retryId(event.toolName, label, ctx.cwd);
			const seen = answered.get(rid);
			if (log.user === "deny") answered.set(rid, "refused");
			else if (log.user && log.user !== "cancel") answered.set(rid, "approved");
			// I.shadow (T21): a call not boxed gets the boundary predicted from its parsed request; a boxed one's is observed at its result.
			const boundary = log.box ? undefined : predictedBoundary(event.toolName, original, log.d?.parsed, e, ctx.cwd);
			pi.appendEntry(
				LOG_TYPE,
				logEntry({
					tool: event.toolName,
					toolCallId: event.toolCallId,
					label,
					d: log.d,
					...(log.box ? { stage: "box" as const, box: log.box } : {}),
					outcome,
					user: log.user,
					askMs: log.askMs,
					error: log.error,
					taint: mon.taint,
					ms: performance.now() - started,
					env: e,
					rules: log.rules,
					cwd: ctx.cwd,
					cardText: log.cardText,
					route: log.route,
					boxNot: log.boxNot,
					request: log.request,
					owed: log.owed,
					shadow: { input: original, ...(seen ? { seen } : {}) },
					...(boundary ? { boundary } : {}),
				}),
			);
		}
	});

	/**
	 * SPEC-decidable I.shadow (T21): the predicted boundary shadow of a call, and the session's next seen set. Log only:
	 * undefined when it cannot be computed. Codex review 2, C16: an edit or write call has no shell parse; its path is read.
	 */
	function predictedBoundary(tool: string, input: Record<string, unknown>, parsed: ParseResult | undefined, e: Env, cwd: string): BoundaryShadow | undefined {
		try {
			const folders = sessionFolders(e, e.roots);
			const file = (tool === "edit" || tool === "write") && typeof input.path === "string" ? (resolveToolPath(input.path, cwd, e.home) ?? undefined) : undefined;
			const crossings = tool === "edit" || tool === "write" ? fileCrossings(file, folders, e) : predictedCrossings(parsed, folders, e);
			const r = cardsFor(crossings, boundarySeen, NO_STANDING, false);
			boundarySeen = r.seen;
			return { confidence: "predicted", crossings, cards: r.cards };
		} catch {
			return undefined;
		}
	}

	/**
	 * Spec §5, §14: run a boxable ask, or an allowed call after a boxed run, in the box. Returns "boxed" when input.command
	 * now holds the wrapper, the reason for a card when the call may not run unboxed, or undefined to go on as before.
	 * Paused, or with sandbox unset, it does nothing.
	 */
	async function boxGate(tool: string, toolCallId: string, input: Record<string, unknown>, d: Decision, log: GateLog, ctx: ExtensionContext, st: RuleStore, e: Env): Promise<"boxed" | string | undefined> {
		if (tool !== "bash" || typeof input.command !== "string") return undefined;
		if (paused || !box.configured) {
			if (d.decision === "ask") log.boxNot = paused ? "paused" : "sandbox not configured";
			return undefined;
		}
		const prep = prepare({ tool, input }, { env: e, cwd: ctx.cwd });
		const plan = planBox(d, prep, box, e, ctx.cwd, routeCtx(ctx));
		if (!plan) {
			if (d.decision === "ask") {
				const v = boxable(d, prep, { env: e, cwd: ctx.cwd, enabled: box.enabled, needsOutside: (c) => box.needsOutside.has(c) || box.related(prep.parsed?.commands) !== undefined });
				if (!v.ok) log.boxNot = v.why;
			}
			return undefined;
		}
		if (plan.kind === "card") {
			log.boxNot = plan.why;
			return `after a sandboxed run this call gets a card: ${plan.why}`;
		}
		const r = await boxRun(toolCallId, input, d, log, ctx, st, e, { follows: plan.follows, tag: plan.follows ? "boxed (follows)" : "boxed" });
		if (r === "boxed") counters.auto++;
		else log.boxNot = r;
		if (r !== "boxed") return plan.follows ? `after a sandboxed run this call must run in the sandbox, and it can't: ${r}` : `not sandboxed: ${r}`;
		return "boxed";
	}

	/**
	 * SPEC-boundary T21: one eligible host call in PROBE_EVERY starts measureBoxCost, unawaited, and logs a box-cost entry.
	 * A call that just reset the secret scans passes its turn to the next eligible call: the next boxed run rescans, and
	 * the probe should not add disk work to that moment.
	 */
	function sampleBoxCost(toolCallId: string, ctx: ExtensionContext, commands: SimpleCommand[] | undefined, rescanned: boolean): void {
		// Gemini review 2, G2-6: with the box or the guard switched off, no probe runs.
		if (paused || !box.enabled || !box.configured || !boxDeps.backend) return;
		box.probeCount++;
		if (box.probeCount < PROBE_EVERY || rescanned) return;
		box.probeCount = 0;
		const { env: e } = setup(ctx);
		// Gemini review G10: an entry goes only into the session the probe started in, and a failing append is dropped.
		const generation = box.generation;
		const entry = (c: object) => {
			if (box.generation !== generation) return;
			try {
				pi.appendEntry(LOG_TYPE, { type: "box-cost", toolCallId, ...c } as BoxCostEntry);
			} catch {}
		};
		void measureBoxCost(boxDeps, e, commands, { policy: box.probePolicy, run: opts.boxCostRun }).then(entry, (err: unknown) =>
			entry({ skipped: `error: ${err instanceof Error ? err.message : String(err)}` }),
		);
	}

	/** Starts a boxed run, boxed to the repos the command touches, with their grants (plus extra exact paths) writable. "boxed", or why it could not start. */
	async function boxRun(toolCallId: string, input: Record<string, unknown>, d: Decision, log: GateLog, ctx: ExtensionContext, st: RuleStore, e: Env, o: { follows: boolean; tag: string; extra?: string[] }): Promise<"boxed" | string> {
		const command = String(input.command);
		const parsed = prepare({ tool: "bash", input }, { env: e, cwd: ctx.cwd }).parsed;
		const cmds = parsed?.commands;
		// T22: a provably read-only call needs no checkpoint, so it runs in a box with no writable root.
		// On Seatbelt only: bwrap keeps the aeb7e07 roots (Gemini review of P1.2, finding 11).
		const readOnly = boxDeps.backend?.name === "seatbelt" && !!parsed?.ok && !!cmds?.length && cmds.every((c) => !c.dynamic && (onlySetsDir(c) || tagsOf(c, e).has("readonly")));
		const rr = readOnly ? { ok: true as const, roots: [] } : runRoots(e, cmds);
		if (!rr.ok) return rr.why;
		// The box would stop git halfway at a protected file and leave the tree half-changed (trial 01a2637e).
		const pf = await gitPreflight(cmds, e, { inflight: [...box.inflight].filter((id) => id !== toolCallId).length });
		if (!pf.ok) return pf.why;
		// T22 (V21, G6, G13): on Seatbelt the session's answers and the pending once-grants are the only grants: the boundary's
		// folders not started in (no undo unless answered so) and its exact paths, legacy box grants among them.
		const held = boxDeps.backend?.name === "seatbelt" ? heldBoundary() : undefined;
		// Gemini review of P1.3, findings 3 and 11: a read-only run is a boxed run too. It takes the pending once-grants and
		// the session's answered folders (no checkpoint: undo false), so tart list after a session answer for its VM folder
		// walls nowhere; a once-grant goes back to the queue when the box cannot start.
		const once = held ? box.takeOnce() : [];
		const answered = held ? [...held.folders.filter((f) => f.from !== "start"), ...once.filter((a) => a.kind === "folder").map((a) => ({ path: a.path, undo: a.undo }))] : [];
		const exact = held ? [...held.exact, ...once.filter((a) => a.kind === "protected").map((a) => a.path)] : [];
		// A granted exact path is written only with its folder's checkpoint, also from a read-only run (finding 3C).
		const exactRoots = held && readOnly ? held.folders.filter((f) => f.undo && exact.some((p) => within(p, f.path))).map((f) => f.path) : [];
		const roots = [...new Set([...rr.roots, ...exactRoots, ...answered.map((f) => f.path)])];
		const checkpointRoots = held ? roots.filter((r) => !answered.some((f) => f.path === r && !f.undo)) : undefined;
		const allowExact = held ? [...exact, ...(o.extra ?? [])] : [...roots.flatMap((root) => st.boxGrants(root)), ...(o.extra ?? [])];
		const r = await startBox(boxDeps, { d, command, cwd: ctx.cwd, env: e, toolCallId, follows: o.follows, allowExact, roots, ...(checkpointRoots ? { checkpointRoots } : {}), signal: ctx.signal ?? undefined });
		if (!r.ok) {
			box.untakeOnce(once);
			return r.why;
		}
		input.command = r.run.wrapped;
		box.boxed.set(toolCallId, r.run);
		// T23 (D7): a door call from this run finds its card's ctx by the run id the box carries.
		// Review 2, finding 12c: under the generation its box started in; a run of a session that has since reset gets no door.
		if (r.run.policy.door && r.run.generation === box.generation) doorRuns.set(r.run.runId, { ctx, toolCallId, command, generation: r.run.generation });
		// Even a run boxed to no root taints: it can write the system temp dir and caches, which later calls read (review 20).
		box.tainted = true;
		log.box = { backend: boxDeps.backend?.name ?? "none", checkpoints: r.run.checkpoints.map((c) => c.id), follows: o.follows, from: d.stage, roots };
		tags.set(toolCallId, o.tag);
		redraw.get(toolCallId)?.();
		return "boxed";
	}

	/** SPEC-boundary I.wall (T22): cards queue on one chain, never two open at once; a card key a sibling already shows is awaited. */
	let cardChain: Promise<unknown> = Promise.resolve();
	const pendingCards = new Map<string, Promise<CardOutcome>>();
	const cardTimeoutMs = opts.cardTimeoutMs ?? 120_000;
	type CardOutcome = { choice: FolderChoice | "waiting" | "aborted" | "no-ui"; askMs?: number; wallCardMs?: number };

	/** One folder card: TUI through show() with a timeout and ctx.signal, else ctx.ui.select with both. */
	async function askCard(m: FolderCardModel, ctx: ExtensionContext, endedAt: number, signalOf: AbortSignal | undefined = ctx.signal ?? undefined): Promise<CardOutcome> {
		if (!ctx.hasUI) return { choice: "no-ui" };
		if (signalOf?.aborted) return { choice: "aborted" };
		counters.asking++;
		refreshStatus(ctx);
		const drawn = performance.now();
		try {
			let choice: CardOutcome["choice"];
			const signal = signalOf;
			if (ctx.mode === "tui") {
				const state = new FolderCardState(m);
				choice = await show<FolderChoice | "waiting" | "aborted">(ctx, (w, t) => folderCardScreen(m, state, w, t), (k) => state.handle(k), state, { ...keyClock, reads: (k) => state.reads(k) }, { timeoutMs: cardTimeoutMs, signal, onTimeout: "waiting", onAbort: "aborted" });
			} else {
				const labels: [string, FolderChoice][] = [
					["Once", { answer: "once", offer: 0 }],
					...(m.onceOnly ? [] : [["This session", { answer: "session", offer: 0 }] as [string, FolderChoice]]),
					...(m.onceOnly || m.offers.length < 2 ? [] : [[`This session: ${m.offers[1]}`, { answer: "session", offer: 1 }] as [string, FolderChoice]]),
					["No", { answer: "no", offer: 0 }],
				];
				const pick = await ctx.ui.select(`pi-guard: ${[m.title, ...m.lines].join("\n")}`, labels.map(([l]) => l), { timeout: cardTimeoutMs, signal });
				choice = labels.find(([l]) => l === pick)?.[1] ?? (signal?.aborted ? "aborted" : "waiting");
			}
			return { choice, askMs: performance.now() - drawn, wallCardMs: drawn - endedAt };
		} finally {
			counters.asking--;
			refreshStatus(ctx);
		}
	}

	/** Open socket cards by key, each with the session generation that showed it (Codex P2.4 #2). */
	const pendingSockets = new Map<string, { generation: number; job: Promise<SocketOutcome>; door?: string }>();
	type SocketOutcome = { choice: SocketChoice | "waiting" | "aborted" | "no-ui"; askMs?: number; wallCardMs?: number };

	/** T23 P2.4: one socket card: TUI through show() with a timeout and ctx.signal, else ctx.ui.select with both. */
	async function askSocketCard(m: SocketCardModel, ctx: ExtensionContext, endedAt: number): Promise<SocketOutcome> {
		if (!ctx.hasUI) return { choice: "no-ui" };
		const signal = ctx.signal ?? undefined;
		if (signal?.aborted) return { choice: "aborted" };
		counters.asking++;
		refreshStatus(ctx);
		const drawn = performance.now();
		try {
			let choice: SocketOutcome["choice"];
			if (ctx.mode === "tui") {
				const state = new SocketCardState(m);
				choice = await show<SocketChoice | "waiting" | "aborted">(ctx, (w, t) => socketCardScreen(m, state, w, t), (k) => state.handle(k), state, { ...keyClock, reads: (k) => state.reads(k) }, { timeoutMs: cardTimeoutMs, signal, onTimeout: "waiting", onAbort: "aborted" });
			} else {
				const labels: [string, SocketChoice][] = [...(m.session ? [["This session", "session"] as [string, SocketChoice]] : []), ...(m.door ? [[`Door per call: ${m.door}`, "door"] as [string, SocketChoice]] : []), ["No", "no"]];
				const pick = await ctx.ui.select(`pi-guard: ${[m.title, ...m.lines].join("\n")}`, labels.map(([l]) => l), { timeout: cardTimeoutMs, signal });
				choice = labels.find(([l]) => l === pick)?.[1] ?? (signal?.aborted ? "aborted" : "waiting");
			}
			return { choice, askMs: performance.now() - drawn, wallCardMs: drawn - endedAt };
		} finally {
			counters.asking--;
			refreshStatus(ctx);
		}
	}

	/** T23 P2.4 (V38): what the agent reads about one socket card. */
	function socketLine(a: SocketAsk, o: WallCardRecord["answer"] | "session-before"): string {
		const head = `pi-guard: the box refused a connect to the unix socket ${a.path}.`;
		const door = a.door ? ` Or the person may run ${a.door} at a door, asked each call.` : "";
		switch (o) {
			case "session":
				return `${head} The person let the box talk to it for this session: run the command again; it runs in the box with that allowed.`;
			case "session-before":
				return `${head} It was answered for this session already: run the command again.`;
			case "door":
				return `${head} The person chose a door for ${a.door}: run the command again, calling ${a.door} by name (not by its full path); each call asks the person at its door.`;
			case "no":
				return `${head} The person refused it; it stays refused for this session.`;
			case "refused-before":
				return `${head} The person refused it earlier in this session; it stays refused.`;
			case "waiting":
				return `${head} A card asked the person and got no answer yet: waiting for the person, not a refusal. Run the command again to ask again.`;
			case "aborted":
				return `${head} The card was closed (stopped); nothing was allowed. Run the command again to ask again.`;
			case "no-ui":
				return `${head} Allowing it needs a person and none is present; nothing was allowed.`;
			default:
				return `${head} More than 3 refused things in one run: run the command again to be asked about it.${door}`;
		}
	}

	/** What the agent reads about one card (V38): what was refused, the answer and its scope, and what to do next. */
	function cardLine(a: WallAsk, o: WallCardRecord["answer"] | "session-before", picked?: string): string {
		const what = a.kind === "folder" ? `the folder ${picked ?? a.offers[0]}` : `the protected path ${a.path}`;
		const head = `pi-guard: the box refused a write to ${a.refused}.`;
		switch (o) {
			case "once":
				return `${head} The person allowed ${what} once: run the command again; its next boxed run may write there.`;
			case "session":
				return `${head} The person allowed ${what} for this session: run the command again; it runs in the box with that allowed.`;
			case "session-before":
				return `${head} The person allowed ${what} for this session already: run the command again; it runs in the box with that allowed.`;
			case "no":
				return `${head} The person refused ${what}; it stays refused for this session.`;
			case "refused-before":
				return `${head} The person refused ${what} earlier in this session; it stays refused.`;
			case "waiting":
				return `${head} A card asked the person about ${what} and got no answer yet: waiting for the person, not a refusal. Run the command again to ask again.`;
			case "aborted":
				return `${head} The card about ${what} was closed (stopped); nothing was allowed. Run the command again to ask again.`;
			case "no-ui":
				return `${head} Allowing ${what} needs a person and none is present; nothing was allowed.`;
			default:
				return `${head} More than 3 refused things in one run: run the command again to be asked about ${what}.`;
		}
	}

	/**
	 * SPEC-boundary I.never, V37 (main-thread decision on the Gemini review of P1.3, findings 2 and 8): what no answer opens
	 * in the path a wall names, or none. Any op: Seatbelt's output reading calls a write under a hidden path a read. A read
	 * is final only at or under a never-read entry (a project secret-named file keeps the aeb7e07 retry card, Open question
	 * 12); a write whenever ungrantable says so. A check that throws is final too: told, never the host route.
	 */
	function finalWall(w: Wall, e: Env): { path: string; line: string } | undefined {
		const p = w.kind === "path" ? w.path : w.kind === "other" ? /^write (.*) \(sandbox log\)$/.exec(w.text)?.[1] : undefined;
		if (p === undefined || !path.isAbsolute(p)) return undefined;
		const read = w.kind === "path" && w.op === "read";
		let why: string | undefined;
		try {
			const hit = read ? neverListEntry(p, e) : undefined;
			why = read ? (hit?.list === "never read" ? `never list: ${hit.entry}` : undefined) : ungrantable(p, e);
		} catch {
			why = "pi-guard could not check this path";
		}
		return why === undefined ? undefined : { path: p, line: `pi-guard: the box refused ${read ? "access to" : "a write to"} ${p}: ${why}. No answer opens it.` };
	}

	/**
	 * SPEC-boundary I.wall, V19, V20, V33, V38 (T22): the cards of one boxed run, at its tool_result, one per refused thing
	 * (at most 3), queued. A grant target only from a record with this run's mark (wallAsk). Answers go into BoxState and
	 * a new Boundary. Walls answered here, refused, waiting or past the cap stay out of needsOutside (G10): the retry is
	 * boxed again; so do walls no answer opens (told) and walls the person allowed after the run started (told: run again).
	 * Every other wall is recorded as before (recordWall). Returns the text for the agent, or none.
	 */
	async function wallCardsAt(toolCallId: string, ctx: ExtensionContext, e: Env, run: { original: string; policy: BoxPolicy }, res: { wall?: PendingWall; recorded?: DenialRecord[]; failed?: boolean }, stale: () => boolean): Promise<{ text?: string; cards: WallCardRecord[] }> {
		const endedAt = performance.now();
		const b = heldBoundary();
		const cards: WallCardRecord[] = [];
		const real = (p: string) => physical(p) ?? p;
		const walls = res.wall?.rec.walls ?? [];
		const wallPath = (w: Wall) => (w.kind === "path" ? real(w.path) : w.kind === "other" ? /^write (.*) \(sandbox log\)$/.exec(w.text)?.[1] : undefined);
		const walled = new Set(walls.map(wallPath).filter((p): p is string => p !== undefined).map(real));
		// A refused write the run did not fail on and no wall names is reported only: a tool probing a cache dir is no card.
		const named = (p: string) => res.failed === true || walled.has(real(p));
		/** By real path: told, never a card and never the host route (also with no boundary or no kernel records). */
		const finals = new Map<string, string>();
		for (const w of walls) {
			const f = finalWall(w, e);
			if (f && !finals.has(real(f.path))) finals.set(real(f.path), f.line);
		}
		// T23 P2.4: a refused connect to a unix socket is its own card when a door is ready (socketOpts).
		const sockets = socketOpts(run.policy, e);
		const each = b ? (res.recorded ?? []).map((r) => ({ r, a: wallAsk(r, b, e, sockets) })) : [];
		// Codex P2.4 #9 (V32, V38): a socket card for every attributed socket record, whatever the exit code or the output
		// (a program that handles the refused connect quietly and exits 0 still met a wall the person and the agent hear of).
		for (const { a } of each) if ("told" in a && a.final === true && named(a.refused) && !finals.has(real(a.refused))) finals.set(real(a.refused), `pi-guard: the box refused a write to ${a.refused}: ${a.told}. No answer opens it.`);
		// Finding 5: a write the person allowed for the session after this run's profile was written (a batch sibling's card).
		const nowAllowed = new Map<string, string>();
		for (const { r, a } of each) {
			const p = real(r.target);
			if (!b || !("told" in a) || a.final === true || !r.attributed || !named(r.target) || finals.has(p) || nowAllowed.has(p)) continue;
			const exactNow = b.exact.includes(p) && !run.policy.allowExact.includes(p);
			const folderNow = b.folders.some((f) => f.from === "session" && within(p, f.path)) && !run.policy.roots.some((x) => within(p, x));
			if (exactNow || folderNow) nowAllowed.set(p, `pi-guard: the box refused a write to ${r.target}. The person allowed it for this session after this run started: run the command again; it runs in the box with that allowed.`);
		}
		// One per refused thing (wallAsks): deduplicated by wallKey, a told wall by its text and path.
		const seen = new Set<string>();
		const shown: CardAsk[] = [];
		for (const { a } of each) {
			const key = "told" in a ? `told:${a.told}\0${a.refused}` : wallKey(a);
			if (seen.has(key)) continue;
			seen.add(key);
			if (!("told" in a) && (a.kind === "socket" || named(a.refused))) shown.push(a);
		}
		if (!shown.length && !finals.size && !nowAllowed.size) {
			if (res.wall) recordWall(box, res.wall);
			return { cards };
		}
		// G10: batch siblings waiting on their go-file are released before any card is awaited.
		if (shown.length) await box.finished(toolCallId);
		const lines: string[] = [];
		let granted = false;
		let asked = 0;
		/** Codex P2.4 #5 (V17): socket keys a person settled (now or earlier this session); a card with no answer settles none. */
		const socketSettled = new Set<string>();
		for (const first of shown) {
			if (first.kind === "socket") {
				const a = first;
				const key = wallKey(a);
				const m = buildSocketCard(a, run.original);
				/** The dialer the answered card showed (Codex P2.4 #6), for the line the agent reads. */
				let lineDoor = a.door;
				const record = (answer: WallCardRecord["answer"], o: { askMs?: number; wallCardMs?: number } = {}) => {
					cards.push({ key, text: m.title, answer, kind: "socket", ...(o.askMs !== undefined ? { askMs: Math.round(o.askMs) } : {}), ...(o.wallCardMs !== undefined ? { wallCardMs: Math.round(o.wallCardMs) } : {}) });
					lines.push(socketLine(lineDoor === a.door ? a : { ...a, door: lineDoor }, answer));
				};
				if (box.refused(key)) {
					socketSettled.add(key);
					record("refused-before");
					continue;
				}
				// V33: answered for the session already (a sibling's card): told, run again.
				if (!stillAsked(a, box)) {
					socketSettled.add(key);
					// A door-per-call answer: the dialer was run by its full path (no link catches it); say to call it by name.
					const door = box.answers.get(key)?.door;
					lines.push(socketLine(door ? { ...a, door } : a, door ? "door" : "session-before"));
					continue;
				}
				if (asked >= 3) {
					record("over-cap");
					continue;
				}
				asked++;
				// Codex P2.4 #2: with no person present nothing is asked and no other card's answer is taken; a card joins only
				// one of this session.
				const generation = box.generation;
				const open = pendingSockets.get(key);
				let job = open && open.generation === generation ? open.job : undefined;
				// Codex P2.4 #6: a door per call is for the dialer the card showed, whichever run waits on that card.
				let shownDoor = job ? open?.door : a.door;
				if (!ctx.hasUI) job = Promise.resolve<SocketOutcome>({ choice: "no-ui" });
				if (!job) {
					shownDoor = a.door;
					const mine = cardChain.then(() => askSocketCard(m, ctx, endedAt));
					cardChain = mine.catch(() => undefined);
					const held = { generation, job: mine, ...(a.door ? { door: a.door } : {}) };
					pendingSockets.set(key, held);
					mine.finally(() => pendingSockets.get(key) === held && pendingSockets.delete(key)).catch(() => undefined);
					job = mine;
				}
				const o = await job;
				if (box.generation !== generation) return { cards };
				lineDoor = shownDoor;
				if (stale()) return { cards };
				const choice = o.choice;
				// A button the card did not offer (a hand-made answer) counts as no answer.
				if (choice !== "no" && !(choice === "session" && a.session) && !(choice === "door" && shownDoor)) {
					record(choice === "session" || choice === "door" ? "aborted" : choice, o);
					continue;
				}
				const answered = { key, kind: "socket" as const, path: a.path, undo: false, root: physical(e.root) ?? e.root };
				let entry: ReturnType<typeof answerEntry>;
				let answer: WallCardRecord["answer"] = choice;
				if (choice === "no") {
					if (!box.refused(key)) entry = answerEntry(answered, "no");
					box.refuse(key);
				} else if (choice === "session") {
					// I.keep, V21: a session answer, written into the session (resume re-checks it), never standing.
					box.answer({ key, scope: "session", kind: "socket", path: a.path, undo: false });
					granted = true;
					entry = answerEntry(answered, "session");
				} else if (shownDoor && doorServer?.addShim(shownDoor)) {
					// No allow: the program's next call from the box asks at its plain door; not written (a resume asks again).
					box.answer({ key, scope: "session", kind: "socket", path: a.path, undo: false, door: shownDoor });
					granted = true;
				} else answer = "aborted";
				if (answer !== "aborted") socketSettled.add(key);
				try {
					if (entry) pi.appendEntry(LOG_TYPE, entry);
				} catch {}
				record(answer, o);
				continue;
			}
			// Finding 15: a wider offer holding a folder the person refused this session is not offered.
			const a: WallAsk = first.kind === "folder" && first.offers.length > 1 && [...box.refusals].some((k) => k.startsWith("folder:") && within(k.slice("folder:".length), first.offers[1])) ? { ...first, offers: [first.offers[0]] } : first;
			const key = wallKey(a);
			const m = buildFolderCard(a, run.original);
			const record = (answer: WallCardRecord["answer"], o: Partial<CardOutcome> = {}, picked?: string) => {
				cards.push({ key, text: m.title, answer, ...(o.askMs !== undefined ? { askMs: Math.round(o.askMs) } : {}), ...(o.wallCardMs !== undefined ? { wallCardMs: Math.round(o.wallCardMs) } : {}) });
				lines.push(cardLine(a, answer, picked));
			};
			if (box.refused(key)) {
				record("refused-before");
				continue;
			}
			// Findings 5 and 15: answered for the session (by a sibling's card, or a wider folder): told, run again.
			if (!stillAsked(a, box) || (a.kind === "folder" && [...box.answers.values()].some((x) => x.kind === "folder" && within(a.offers[0], x.path)))) {
				lines.push(cardLine(a, "session-before"));
				continue;
			}
			if (asked >= 3) {
				record("over-cap");
				continue;
			}
			asked++;
			let job = pendingCards.get(key);
			if (!job) {
				const mine = cardChain.then(() => askCard(m, ctx, endedAt));
				cardChain = mine.catch(() => undefined);
				pendingCards.set(key, mine);
				mine.finally(() => pendingCards.get(key) === mine && pendingCards.delete(key)).catch(() => undefined);
				job = mine;
			}
			const o = await job;
			// A session reset during the card drops the answer.
			if (stale()) return { cards };
			if (typeof o.choice !== "object") {
				record(o.choice, o);
				continue;
			}
			const picked = a.kind === "folder" ? (a.offers[o.choice.offer] ?? a.offers[0]) : a.path;
			// I.keep, V21 (P1.4): a session answer or a refusal goes into the session (resume replays it), never into standing.json.
			let entry: ReturnType<typeof answerEntry>;
			const answered = { key, kind: a.kind, path: picked, undo: a.undo, root: physical(e.root) ?? e.root };
			// Gemini review of P1.4, finding 11: batch siblings awaiting one card log its refusal once.
			if (o.choice.answer === "no") {
				if (!box.refused(key)) entry = answerEntry(answered, "no");
				box.refuse(key);
			} else if (!box.answers.has(key)) {
				// A git hook or config path is once only, whatever the answer said (G5).
				const scope = a.kind === "protected" && a.onceOnly ? "once" : o.choice.answer;
				box.answer({ key, scope, kind: a.kind, path: picked, undo: a.undo });
				granted = true;
				entry = answerEntry(answered, scope);
			}
			try {
				if (entry) pi.appendEntry(LOG_TYPE, entry);
			} catch {
				// The answer holds for this session either way; only a resume would ask again.
			}
			record(o.choice.answer === "session" && a.kind === "protected" && a.onceOnly ? "once" : o.choice.answer, o, picked);
		}
		lines.push(...finals.values(), ...nowAllowed.values());
		if (granted) rebuildBoundary(e);
		// Finding 4: every record of a key shown here is handled, not only the one its card names.
		const shownKeys = new Set(shown.map(wallKey));
		// T23 P2.4 (review F10b): the network wall is handled when every attributed connect record of the run was a socket card
		// shown here; the retry then runs in the box (with the session allow), never on the aeb7e07 route.
		const connects = (res.recorded ?? []).filter((r) => r.attributed && r.op === "network-outbound");
		// Codex P2.4 #5 (V17): only a socket card a person answered (now or before) handles it; with no person present, a
		// timeout or a closed card, the network wall stays, so the retry meets aeb7e07's gate (blocked without UI).
		const netHandled = connects.length > 0 && connects.every((r) => socketSettled.has(socketKey(r.target)));
		const handled = new Set([...each.flatMap(({ a }) => (!("told" in a) && shownKeys.has(wallKey(a)) ? [real(a.refused)] : [])), ...finals.keys(), ...nowAllowed.keys()]);
		const rest = walls.filter((w) => {
			if (w.kind === "network") return !netHandled;
			const p = wallPath(w);
			return p === undefined || !handled.has(real(p));
		});
		if (res.wall) recordWall(box, res.wall, rest);
		if (rest.length) lines.unshift(blockedLine(rest, res.wall?.partial));
		return { text: lines.join("\n"), cards };
	}

	/**
	 * Spec §13: every wall of the command's last boxed run verified, with kernel evidence. Ask about those paths: once
	 * re-boxes with them writable, always saves them as grants first, deny blocks. Every answer is recorded.
	 */
	async function wallGate(toolCallId: string, input: Record<string, unknown>, d: Decision, rec: WallRecord, targets: WallTarget[], log: GateLog, ctx: ExtensionContext, st: RuleStore, e: Env): Promise<"boxed" | string> {
		const command = String(input.command);
		const kinds = [...new Set(targets.map((t) => t.kind))];
		const built = buildWallModel({ command, targets, checkpointId: rec.checkpointId, history: kinds.map((kind) => ({ kind, ...st.wallHistory(rec.root, kind) })), env: e });
		// SPEC-boundary V21 (T22): on Seatbelt a card never writes a standing answer; Always is gone (standing only by /guard keep).
		const model = boxDeps.backend?.name === "seatbelt" ? { ...built, always: false, focus: "once" as const, noAlways: "A card never saves an answer for good: each run asks." } : built;
		counters.asking++;
		refreshStatus(ctx);
		let choice: WallChoice | undefined;
		const shown = performance.now();
		try {
			if (ctx.mode === "tui") {
				const state = new WallState(model.focus, model.always);
				choice = await show<WallChoice>(ctx, (w, t) => wallScreen(model, state, w, t), (k) => state.handle(k), state, { ...keyClock, reads: (k) => state.reads(k) });
			} else {
				const labels = ([["Allow in the box once", "once"], ["Always in this project", "always"], ["Deny", "deny"]] as [string, WallChoice][]).filter(([, c]) => model.always || c !== "always");
				const ordered = model.focus === "always" ? [labels[1], labels[0], labels[2]] : labels;
				const about = [model.title, ...model.others, ...(model.checkpointLine ? [model.checkpointLine] : []), ...model.historyLines];
				const pick = await ctx.ui.select(`pi-guard: ${about.join("\n")}`, ordered.map(([l]) => l));
				choice = ordered.find(([l]) => l === pick)?.[1] ?? (pick === undefined ? "cancel" : "deny");
			}
		} finally {
			counters.asking--;
		}
		log.askMs = performance.now() - shown;
		log.cardText = model.title;
		// A git hook or git config path is never saved for good, whatever the answer said.
		if (choice === "always" && !model.always) choice = "once";
		const allowed = choice === "once" || choice === "always";
		log.user = choice === "once" ? "box-once" : choice === "always" ? "box-always" : choice === "cancel" ? "cancel" : "deny";
		for (const k of kinds) st.recordWallAnswer(rec.root, k, allowed);
		if (!allowed) return "blocked by user";
		const paths = targets.map((t) => t.path);
		// Saved under the run root holding the path (the innermost), where the next run into that repo reads its grants.
		const owner = (p: string) => rec.policy.roots.filter((r) => within(p, r)).sort((a, b) => b.length - a.length)[0] ?? rec.root;
		// SPEC-decidable V21: kept only once the re-boxed run has run; the run itself gets the paths through extra.
		if (choice === "always") {
			log.keeps = paths.map((p): Keep => {
				const root = owner(p);
				return { what: `box grant ${p}`, write: () => (st.grantBoxWrite(root, p) ? { ok: true, undo: () => st.revokeBoxWrite(root, p) } : { ok: true }) };
			});
		}
		// finishBox records the command again if the new run hits a wall.
		box.needsOutside.delete(command);
		const r = await boxRun(toolCallId, input, d, log, ctx, st, e, { follows: d.decision === "allow", extra: paths, tag: choice === "always" ? "you · box always" : "you · box once" });
		if (r !== "boxed") box.needsOutside.set(command, rec);
		return r;
	}

	async function gate(
		tool: string,
		toolCallId: string,
		input: Record<string, unknown>,
		label: string,
		log: GateLog,
		ctx: ExtensionContext,
		st: RuleStore,
		mon: TraceMonitor,
		e: Env,
	): Promise<{ block: true; reason: string } | undefined> {
		const agentsMd = readText(path.join(ctx.cwd, "AGENTS.md")) ?? readText(path.join(ctx.cwd, "CLAUDE.md"));
		const rules = st.all().map((r) => r.rule);
		log.rules = rules;
		const scripts = st.allScripts();
		const activeScripts = activeScriptsSet();
		const originalPrep = prepare({ tool, input }, { env: e, cwd: ctx.cwd });
		/** Spec §6, §13: this exact command hit a wall in the box earlier this session. */
		const wallRec = tool === "bash" && !paused && box.configured && typeof input.command === "string" ? box.needsOutside.get(input.command) : undefined;
		const d =
			(paused
				? decidePaused(
						{ tool, input },
						{
							env: e,
							cwd: ctx.cwd,
							rules,
							scripts,
							pendingMutations,
							activeScripts,
							detachedWriterTainted,
							monitor: mon,
							sandboxes: st.settings.sandboxes,
						},
					)
				: undefined) ??
			(await decide(
			{ tool, input },
			{
				env: e,
				cwd: ctx.cwd,
				rules,
				scripts,
				pendingMutations,
				activeScripts,
				detachedWriterTainted,
				monitor: mon,
				sandboxes: st.settings.sandboxes,
				classify: classifierFor(ctx, st),
				thresholds: thresholds(st),
				userMessages: recentUserMessages(ctx),
				agentsMd,
				readGitInfo,
				readFile: readText,
				readGitDiff,
				signal: ctx.signal ?? undefined,
				// T24 (I.job, D3): the local lifetime forms run boxed as jobs only while jobs are ready (V17 give-up 5).
				...(jobsReady(ctx) ? { jobs: true as const } : {}),
			},
		));
		log.d = d;
		// SPEC-decidable I.owed: the debt of the whole request, from the verdict and the box history, before any route.
		const request = buildRequest({ tool, input }, originalPrep, ctx.cwd);
		const boxPlan = tool === "bash" && !paused && box.configured && typeof input.command === "string" ? planBox(d, originalPrep, box, e, ctx.cwd, routeCtx(ctx)) : undefined;
		log.request = request;
		log.owed = owedOf(d, request, { mustBox: boxPlan?.kind === "box" && boxPlan.follows, boxable: boxPlan?.kind === "box", cardAfterBox: boxPlan?.kind === "card", wall: wallRec !== undefined, taint: mon.taint });
		if (d.matched?.length) st.recordHits(d.matched);
		if (d.matchedScripts?.length) st.recordScriptHits(d.matchedScripts);
		const block = (reason: string, allowHint = true) => {
			counters.blocked++;
			refreshStatus(ctx);
			const hint = allowHint && !paused && st.settings.suggestScripts !== false && isInlineCodeCall(originalPrep, e) ? `\n${inlineBlockHint()}` : "";
			return { block: true as const, reason: `${reason}${hint}` };
		};
		let tag = allowTag(d, st.all());
		log.route = "block";
		if (d.stage === "hard-deny") return block(`■ blocked by pi-guard (hard rule): ${d.reason}. Hard rules never prompt; do this another way.`, false);
		// SPEC-decidable V23: before the wall and the box, which would otherwise take it. No card: no answer makes it supervised.
		if (d.stage === "unsupervised") return block(`■ refused by pi-guard (unsupervised job): ${d.reason}. pi-guard cannot supervise a job that outlives the call, and no answer changes that. Run it in the foreground, or ask the person to start a long-lived job`, false);
		// T24 (D5 (2), review G1 F2, OQ17): a job runs only in the box, and only while jobs are still ready right now; else the
		// aeb7e07 refusal, with why. Deny rules and hard rules keep their own text (they answer first).
		const jobBlock = (why: string) => block(`■ refused by pi-guard (unsupervised job): ${d.job}. pi-guard cannot supervise a job that outlives the call, and no answer changes that. Run it in the foreground, or ask the person to start a long-lived job (${why})`, false);
		if (d.job !== undefined && !(d.decision === "deny" && d.stage !== "monitor")) {
			if (!jobsReady(ctx)) return jobBlock("jobs are off right now");
			const rt = routeOf(d, originalPrep, box, e, ctx.cwd, routeCtx(ctx));
			if (rt !== "box" && rt !== "card") return jobBlock("it would run outside the sandbox");
		}
		const targets = wallRec && reboxable(d, originalPrep, box, e, ctx.cwd, routeCtx(ctx)) ? verifiedTargets(wallRec, e) : undefined;
		if (wallRec && targets) {
			log.route = "wall";
			if (!ctx.hasUI) return block("pi-guard: needs approval and no UI is available (the sandboxed run hit a wall)");
			const r = await wallGate(toolCallId, input, d, wallRec, targets, log, ctx, st, e);
			if (r === "blocked by user") return block("pi-guard: blocked by user");
			if (r !== "boxed") return block(`pi-guard: could not run it in the sandbox again (${r}); it did not run`);
			if (d.inlineCode === true) askedInline.add(toolCallId);
			if (d.parsed) mon.observe({ tool: "bash", parsed: d.parsed });
			refreshStatus(ctx);
			return undefined;
		}
		const boxed = await boxGate(tool, toolCallId, input, d, log, ctx, st, e);
		if (boxed === "boxed") {
			log.route = "box";
			if (d.parsed) mon.observe({ tool: "bash", parsed: d.parsed });
			refreshStatus(ctx);
			return undefined;
		}
		// A box that could not run: an ask keeps its card; an allowed call that had to be boxed gets one (fail closed).
		const shown: Decision = !boxed ? d : d.decision === "allow" ? { ...d, decision: "ask", reason: `${boxed}. ${d.reason}` } : { ...d, reason: `${d.reason} (${boxed})` };
		// SPEC-boundary V34 (T22, G21): a card whose yes runs the call in the box says so, and its yes never runs it on the host.
		const boxOnYes = !boxed && tool === "bash" && !paused && box.configured && typeof input.command === "string" && routeOf(d, originalPrep, box, e, ctx.cwd, routeCtx(ctx), true) === "box";
		// T24 (D5 (2)): a job whose box did not start, or whose card's yes would not run it in the box, never runs on the host.
		if (d.job !== undefined && !(d.decision === "deny" && d.stage !== "monitor") && !(boxOnYes && !boxed)) return jobBlock(boxed ? `the sandbox could not start it: ${boxed}` : "it would run outside the sandbox");
		if (shown.decision === "ask" || (d.stage === "monitor" && ctx.hasUI)) {
			if (!ctx.hasUI) return block(`pi-guard: needs approval and no UI is available (${shown.reason})`);
			log.route = "card";
			log.cardText = shown.reason;
			const wallNote = wallRec ? [`Blocked in the sandbox: ${describeWalls(wallRec.walls)}`, ...(wallRec.checkpointId ? [`checkpoint ${wallRec.checkpointId.slice(0, 8)} was taken before the sandboxed attempt; /guard rollback undoes it`] : [])] : undefined;
			const res = await ask(ctx, tool, label, shown, st, mon, e, boxed && d.decision === "allow" ? boxed : undefined, wallNote, wallRec?.walls.some((w) => w.kind === "network"), boxed && d.decision !== "allow" ? boxed : undefined, boxOnYes);
			log.user = res.user;
			log.askMs = res.askMs;
			if (wallRec) for (const k of answerKinds(wallRec, e)) st.recordWallAnswer(wallRec.root, k, res.allowed);
			if (!res.allowed) return block(res.blockReason ?? "pi-guard: blocked by user");
			if (res.keeps?.length) log.keeps = res.keeps;
			if (res.verifiedScriptPaths?.length) log.verifiedScriptPaths = res.verifiedScriptPaths;
			if (d.inlineCode === true) askedInline.add(toolCallId);
			tag = res.tag;
			if (boxOnYes) {
				const r = await boxRun(toolCallId, input, d, log, ctx, st, e, { follows: false, tag: res.tag ?? "boxed" });
				// SPEC-boundary V38: the person said yes to a boxed run; a host run was not on the card.
				if (r !== "boxed") {
					log.boxNot = r;
					return block(`■ refused by pi-guard: approved to run in the sandbox, but the sandbox could not start it (${r}); it did not run`, false);
				}
				if (d.parsed) mon.observe({ tool: "bash", parsed: d.parsed });
				refreshStatus(ctx);
				return undefined;
			}
		} else if (d.decision !== "allow") return block(`pi-guard: denied (${d.stage}): ${d.reason}`);
		else {
			log.route = "auto";
			counters.auto++;
		}
		if (tag) {
			tags.set(toolCallId, tag);
			redraw.get(toolCallId)?.();
		}
		if (tool === "bash" && d.parsed) mon.observe({ tool: "bash", parsed: d.parsed });
		else mon.observe({ tool });
		refreshStatus(ctx);
		return undefined;
	}

	// Transcript: a dim "why allowed" tag at the right of bash/edit/write tool lines.
	pi.registerToolRenderer((toolName, next) => {
		const base = next();
		const inner = base?.renderCall;
		if (!GATED_TOOLS.has(toolName) || !base || !inner) return base;
		return {
			...base,
			renderCall(args, theme, context) {
				redraw.set(context.toolCallId, context.invalidate);
				const prev = context.lastComponent as (Component & { inner?: Component }) | undefined;
				const comp = inner(args, theme, { ...context, lastComponent: prev?.inner });
				const wrapped: Component & { inner: Component } = {
					inner: comp,
					render: (width: number) => withTag(comp.render(width), tags.get(context.toolCallId), width, theme),
					invalidate: () => comp.invalidate(),
				};
				return wrapped;
			},
		};
	});

	async function testCommand(ctx: ExtensionContext, st: RuleStore, mon: TraceMonitor, e: Env, text: string): Promise<string> {
		const m = text.trim().match(/^(edit|write)\s+(.+)$/);
		const call = m ? { tool: m[1], input: { path: m[2] } } : { tool: "bash", input: { command: text } };
		const a = analyse(call, {
			env: e,
			sandboxes: st.settings.sandboxes,
			cwd: ctx.cwd,
			rules: st.all().map((r) => r.rule),
			scripts: st.allScripts(),
			pendingMutations,
			activeScripts: activeScriptsSet(),
			detachedWriterTainted,
			monitor: mon,
		});
		if (a.final) return `${text}\n→ ${a.final.decision} (${a.final.stage}): ${a.final.reason}`;
		const p = a.pending as Decision;
		return `${text}\n→ ask: ${p.reason}; Jev ${p.envelope ? "would be asked and may allow it" : `would be asked but can't allow it (${p.envelopeReason})`}`;
	}

	function folderOptions(e: Env, mon: TraceMonitor) {
		const sessionReason = mon.taint ? "This session read a secret." : mon.untrusted ? "This session read third-party content." : undefined;
		return folders.inventory(e).map(({ dir, reason }) => {
			const inactive = reason ?? sessionReason;
			const label = inactive ? `Inactive — ${inactive} ${dir.path}` : dir.path;
			return { dir, label, description: inactive ? label : folderScope(dir) };
		});
	}

	async function manager(ctx: ExtensionContext): Promise<void> {
		const { store: st, monitor: mon, env: e } = setup(ctx);
		const state = new RulesState([], [], CONFIG_FILE);
		let message: string | undefined;
		for (;;) {
			const options = folderOptions(e, mon);
			state.folderCount = options.length;
			state.scriptCount = st.allScripts().length;
			state.rows = rulesRows(st.all(), e, new Date());
			const refusal = folderTrustRefusal(e);
			state.notes = refusal ? [...st.warnings, refusal] : st.warnings;
			state.sel = Math.min(state.sel, Math.max(0, state.visible().length - 1));
			const msg = message;
			state.hover = undefined;
			const act = await show<RulesAction>(ctx, (w, t) => rulesScreen(state, w, t, msg), (k) => state.handle(k), state);
			message = undefined;
			if (!act || act.kind === "close") return;
			if (act.kind === "folders") {
				const selected = await ctx.ui.select("Revoke folder trust", options.map((option) => option.label));
				const dir = options.find((option) => option.label === selected)?.dir;
				if (dir && await ctx.ui.confirm("Revoke folder trust?", folderScope(dir))) {
					message = revokeFolder(dir);
				}
			} else if (act.kind === "scripts") {
				const rows = scriptPickerRows(st.allScripts(), e);
				const selected = await ctx.ui.select("Saved scripts (select to revoke)", rows.map((row) => row.label));
				const row = rows.find((item) => item.label === selected);
				if (row) {
					if (row.entry.source === "config") {
						const r = st.removeScript(row.entry);
						message = r.reason ?? `edit ${CONFIG_FILE} to change config scripts`;
					} else if (await ctx.ui.confirm("Revoke script allowlist?", row.confirmText)) {
						const r = st.removeScript(row.entry);
						message = r.ok ? `revoked: ${row.confirmText}` : `not revoked: ${r.reason}`;
					}
				}
			} else if (act.kind === "open") message = `config: ${CONFIG_FILE}\nglobal rules: ${st.globalFile}\nproject rules: ${path.join(ctx.cwd, ".pi", "pi-guard.json")}`;
			else if (act.kind === "filter") state.filter = (await ctx.ui.input("Filter rules", state.filter || "text in the rule")) ?? state.filter;
			else if (act.kind === "test") {
				const cmd = await ctx.ui.input("Test a command (no Jev): what would pi-guard do?", "pnpm test");
				if (cmd?.trim()) message = await testCommand(ctx, st, mon, e, cmd.trim());
			} else if (act.kind === "delete") {
				if (await ctx.ui.confirm("Delete rule?", `${act.row.effect} ${act.row.label} (${act.row.scope})`)) {
					const r = st.remove(act.row.saved);
					message = r.ok ? `deleted: ${act.row.label}` : `not deleted: ${r.reason}`;
				}
			} else if (act.kind === "move") {
				const scopes = (["session", "project", "global"] as Scope[]).filter((s) => s !== act.row.saved.scope && (s !== "project" || ctx.isProjectTrusted()));
				const to = await ctx.ui.select(`Move “${act.row.label}” to`, scopes);
				if (to) {
					const r = st.replace(act.row.saved, act.row.saved.rule, to as Scope);
					message = r.ok ? `moved to ${to}${r.warnings.length ? ` (${r.warnings.join("; ")})` : ""}` : `not moved: ${r.reason}`;
				}
			} else if (act.kind === "edit") {
				const old = act.row.saved.rule;
				const current = ruleText(old, e);
				const text = await ctx.ui.input(`Edit rule (now: ${current}). Examples: pnpm test *, deny git push, edit src/**`, current);
				if (text?.trim()) {
					const parsed = parseRule(text, e, { pathGlob: old.pathGlob, ...(old.net !== undefined ? { net: old.net } : {}), ...(old.host ? { host: old.host } : {}) });
					let rule: Rule | undefined = parsed.rule;
					if (rule && rule.extraArgs && rule.program === old.program && old.flags?.deny) rule = { ...rule, flags: { ...rule.flags, deny: old.flags.deny } };
					if (!rule) message = `not saved: ${parsed.warnings.join("; ") || "could not read the rule"}`;
					else {
						const r = st.replace(act.row.saved, rule);
						message = r.ok ? `saved: ${describe(rule)}${[...parsed.warnings, ...r.warnings].map((w) => `\n▲ ${w}`).join("")}` : `not saved: ${r.reason}`;
					}
				}
			}
		}
	}

	function revokeFolder(dir: TrustedDir | undefined): string {
		try {
			if (dir && folders.revoke(dir)) return `Revoked folder trust for ${dir.path}`;
		} catch (err) {
			return `Could not revoke folder trust: ${String(err)}`;
		}
		const paths = folders.stored().map((d) => d.path);
		return `Nothing matched. Current folder grants: ${paths.length ? paths.join("\n") : "none"}`;
	}

	/**
	 * SPEC-boundary I.keep (T22, P1.4): what the session's cards granted (once and session answers, resumed ones too), one
	 * item per path, each with why it may not be standing: I.keep's table, a path no answer opens, a git hook or config path.
	 */
	function keepItems(e: Env): KeepItem[] {
		const items = new Map<string, KeepItem>();
		for (const a of box.used) {
			const k = `${a.kind}:${a.path}`;
			const x = items.get(k) ?? { kind: a.kind, path: a.path, scopes: [] };
			if (!x.scopes.includes(a.scope)) x.scopes.push(a.scope);
			items.set(k, x);
		}
		// T23 P2.2 (I.keep, review F14d): machines and built-in calls answered for the session.
		for (const a of box.doorAnswers.values())
			items.set(a.key, a.kind === "machine" ? { kind: "machine", path: a.machine, scopes: ["session"] } : { kind: "door call", path: a.argv.join(" "), scopes: ["session"] });
		// T23 P2.3 (I.keep): plain door calls and the helper run on a Once.
		for (const a of box.doorOnce) if (!items.has(a.key)) items.set(a.key, { kind: a.kind === "helper" ? "helper" : "door call", path: a.argv.join(" "), scopes: ["once"] });
		// Gemini review of P1.4, finding 5: the folder holding an exact path may be one a card added, not only a start folder.
		const folders = (heldBoundary()?.folders ?? []).map((f) => f.path);
		for (const x of items.values()) {
			try {
				const folder = x.kind === "protected" ? folders.find((f) => x.path !== f && within(x.path, f)) : undefined;
				// T23 P2.4 (I.keep): a socket: session; /guard keep <n> gets the P1.4 line (no standing write yet). A door-per-call
				// answer or a door-only socket is never standing.
				if (x.kind === "socket") {
					if (box.answers.get(socketKey(x.path))?.door !== undefined) x.notStanding = "door per call: each call asks at its door";
					else if (socketDoorOnly(x.path, e, doorPenv()) !== undefined) x.notStanding = "only a door may reach it";
					continue;
				}
				if (x.kind === "machine" || x.kind === "door call" || x.kind === "helper") {
					if (!KEEP[x.kind === "machine" ? "machine" : x.kind === "helper" ? "helper" : x.scopes.includes("session") ? "builtin" : "door"].standing) x.notStanding = "I.keep never makes it standing";
					continue;
				}
				x.notStanding = !KEEP[x.kind].standing
					? "I.keep never makes it standing"
					: (ungrantable(x.path, e) ??
						(x.kind === "folder" && containsNever(x.path, e) ? "it holds a never-list entry" : undefined) ??
						(folder && gitControlPaths(folder, e).some((g) => within(x.path, g) || within(x.path, physical(g) ?? g)) ? "a git hook or config path: each run asks" : undefined));
			} catch {
				x.notStanding = "pi-guard could not check this path";
			}
		}
		return [...items.values()];
	}

	async function boxCommand(ctx: ExtensionContext, arg: string | undefined): Promise<void> {
		if (arg === "off") {
			box.enabled = false;
			box.note = "box off";
			ctx.ui.notify("pi-guard: sandbox off for this session. Calls it would have run boxed get a card.", "info");
		} else if (arg === "on") {
			if (!box.configured) ctx.ui.notify(`pi-guard: the sandbox is not set up. Add "sandbox": "on" to ${CONFIG_FILE} and start a new session.`, "warning");
			else if (!boxDeps.backend || !(await box.ready)) ctx.ui.notify("pi-guard: the sandbox is not available this session (no backend, or its self-test failed).", "warning");
			else {
				box.enabled = true;
				box.note = undefined;
				ctx.ui.notify("pi-guard: sandbox on.", "info");
			}
		}
		if (arg === "off" || arg === "on") {
			if (env) rebuildBoundary(env);
		} else {
			const state = !box.configured ? "not set up" : box.enabled ? `on (${boxDeps.backend?.name})` : (box.note ?? "off");
			const walls = [...box.needsOutside].map(([c, w]) => `  needs outside: ${c.split("\n")[0]}${w.checkpointId ? ` (checkpoint ${w.checkpointId.slice(0, 12)} before it)` : ""}`);
			ctx.ui.notify([`pi-guard sandbox: ${state}${box.tainted ? "; a boxed run happened, so calls that may run changed code are boxed or asked" : ""}`, ...walls].join("\n"), "info");
		}
		refreshStatus(ctx);
	}

	const command = {
		description: "pi-guard rules: open the manager, or `scripts` / `untrust-script <path>` / `trust <path>` / `untrust <path>` / `reload` / `list` / `stats` / `rollback [diff] [n] [file]` / `box [on|off]` / `boundary` / `jobs` (jobs running in the sandbox) / `stop <id>` (stop one) / `keep` (what cards granted this session) / `admit [tool]` (the admitted tools, or what pi records about one; the write waits for a confirm step), or `off` / `on` to pause it for this session",
		handler: async (args: string, ctx: ExtensionContext) => {
			const { store: st, monitor: mon, env: e } = setup(ctx);
			if (args.trim() === "scripts") {
				const scripts = st.allScripts();
				if (scripts.length === 0) {
					ctx.ui.notify("pi-guard: no saved scripts", "info");
				} else {
					ctx.ui.notify(scripts.map((entry) => formatScriptLine(entry, e)).join("\n"), "info");
				}
				return;
			}
			const untrustScript = /^untrust-script(?:\s+(.+))?$/u.exec(args.trim());
			if (untrustScript) {
				const raw = untrustScript[1]?.trim();
				if (!raw) {
					ctx.ui.notify("Usage: /guard untrust-script <path>", "warning");
					return;
				}
				const resolved = resolveIn(ctx.cwd, raw, home) ?? raw;
				const { removed, configSkipped } = st.removeScriptsByPath(resolved);
				if (removed > 0 && configSkipped > 0) {
					ctx.ui.notify(`pi-guard: removed ${removed} script pin${removed === 1 ? "" : "s"}; ${configSkipped} config script${configSkipped === 1 ? "" : "s"} skipped (edit ${CONFIG_FILE} to change config scripts)`, "warning");
				} else if (removed > 0) {
					ctx.ui.notify(`pi-guard: removed ${removed} script pin${removed === 1 ? "" : "s"} for ${raw}`, "info");
				} else if (configSkipped > 0) {
					ctx.ui.notify(`pi-guard: ${configSkipped} matching script${configSkipped === 1 ? "" : "s"} come from ${CONFIG_FILE}; edit that file to remove them`, "warning");
				} else {
					ctx.ui.notify(`pi-guard: no saved script matched ${raw}`, "info");
				}
				return;
			}
			const folderCommand = /^(trust|untrust)(?:\s+(.+))?$/u.exec(args.trim());
			if (folderCommand) {
				const p = folderCommand[2] && resolveIn(ctx.cwd, folderCommand[2], home);
				if (!p) {
					ctx.ui.notify(`Usage: /guard ${folderCommand[1]} <path>`, "warning");
				} else if (folderCommand[1] === "untrust") {
					const spelling = path.resolve(p);
					const canonical = physical(spelling);
					const records = folders.stored();
					const dir = records.find((d) => d.path === canonical) ?? records.find((d) => d.path === spelling);
					ctx.ui.notify(revokeFolder(dir), "info");
				} else {
					const dir = trustedDir(p, e);
					if (dir && folders.grant(dir, e)) ctx.ui.notify(folderScope(dir), "info");
					else ctx.ui.notify(folderTrustRefusal(e) ?? `Folder trust refused: ${p} must be an eligible existing directory and the global store must be writable.`, "warning");
				}
				return;
			}
			const keep = /^keep(?:\s+(.*))?$/u.exec(args.trim());
			if (keep) {
				const items = keepItems(e);
				if (keep[1] === undefined) {
					ctx.ui.notify(keepLines(items).join("\n"), "info");
					return;
				}
				// Task 15: paced typed-in keys pass the confirm show() gives, so nothing is written to standing.json yet (I.keep).
				const n = /^\d+$/u.test(keep[1].trim()) ? Number(keep[1].trim()) : Number.NaN;
				const item = items[n - 1];
				if (!item) ctx.ui.notify(`pi-guard: no item ${keep[1].trim()}. /guard keep lists what cards granted this session.`, "warning");
				else if (item.notStanding) ctx.ui.notify(`pi-guard: ${item.path} cannot be kept: ${item.notStanding}.`, "warning");
				else ctx.ui.notify(`pi-guard: /guard keep ${n} is not available yet: needs a confirm step typed input cannot pass. Nothing was kept.`, "warning");
				return;
			}
			const boxArg = /^box(?:\s+(on|off))?$/u.exec(args.trim());
			if (boxArg) return boxCommand(ctx, boxArg[1]);
			const rollback = /^rollback(?:\s+(.*))?$/u.exec(args.trim());
			if (rollback) {
				try {
					const { runRollback } = await import("../src/checkpoint/command.ts");
					const roots = [...new Set([ctx.cwd, ...(e.worktrees ?? []), ...box.boxedRoots].flatMap((r) => physical(r) ?? []))];
					await runRollback(checkpoints, roots, rollback[1] ?? "", {
						hasUI: ctx.hasUI,
						notify: (m, level) => ctx.ui.notify(m, level),
						confirm: (title, message) => ctx.ui.confirm(title, message),
					});
				} catch (err) {
					ctx.ui.notify(`pi-guard: rollback is not available: ${String(err)}`, "error");
				}
				return;
			}
			if (args.trim() === "on") {
				paused = false;
				if (sessionBoundary) sessionBoundary = { ...sessionBoundary, off: false };
				refreshStatus(ctx);
				ctx.ui.notify("pi-guard: on. Rules, Jev and ask cards are back.", "info");
				return;
			}
			if (args.trim() === "off") {
				if (!ctx.hasUI) {
					ctx.ui.notify("pi-guard: /guard off needs a UI to confirm, so the guard stays on.", "warning");
					return;
				}
				const off = new OffState();
				// P1.1 review finding 2: a session that started while the card was open is not this answer's to pause.
				const generation = box.generation;
				const yes =
					ctx.mode === "tui"
						? await show<boolean>(ctx, (w, t) => offScreen(off, w, t), (k) => off.handle(k), off, { ...keyClock, reads: (k) => off.reads(k) })
						: await ctx.ui.confirm("Turn pi-guard off for this session?", "Calls that may fetch code, ssh or copies to a host you have not trusted, secret reads and writes to startup files still go through the guard. Hard rules and your deny rules still block. /guard on turns it back on.");
				if (box.generation !== generation) return;
				if (!yes) {
					ctx.ui.notify("pi-guard: still on.", "info");
					return;
				}
				paused = true;
				if (sessionBoundary) sessionBoundary = { ...sessionBoundary, off: true };
				refreshStatus(ctx);
				ctx.ui.notify("pi-guard: off for this session. Calls run without asking, except ones that may fetch code (curl, git pull, npm install), ssh or copies to a host you have not trusted, secret reads and writes to startup files. Hard rules and your deny rules still block. /guard on turns it back on.", "warning");
				return;
			}
			// SPEC-decidable I.admit, V31 (T23 P2.5): the facts and the entry; nothing is written until a confirm step typed input
			// cannot pass exists (P1.4), so no tool can be admitted this step.
			const admitArg = /^admit(?:\s+(\S+))?$/u.exec(args.trim());
			if (admitArg) {
				const name = admitArg[1];
				if (!name) {
					ctx.ui.notify(admitListLines(toolsView(), ADMIT_READS_SETTINGS ? 0 : (st.settings.admit?.length ?? 0), CONFIG_FILE).join("\n"), "info");
					return;
				}
				const info = toolIdentity(name);
				if (!info) {
					ctx.ui.notify(admitUnknownLine(name), "warning");
					return;
				}
				const file = info.sourceInfo?.path;
				let real: string | undefined;
				try {
					real = file && path.isAbsolute(file) ? fs.realpathSync(file) : undefined;
				} catch {
					real = undefined;
				}
				ctx.ui.notify(admitLines({ name, info, real, admission: admitTool(name, info, admitListOf(st)), agentDir: path.join(home, ".pi", "agent"), configFile: CONFIG_FILE }).join("\n"), "warning");
				return;
			}
			if (args.trim() === "boundary") {
				ctx.ui.notify(boundaryLines(withJobs(heldBoundary() ?? buildBoundary(e, { paused, boxOff: boxOffWhy(), tools: toolsView() }))).join("\n"), "info");
				return;
			}
			if (args.trim() === "jobs") {
				ctx.ui.notify(jobsLines().join("\n"), "info");
				return;
			}
			const stopArg = /^stop(?:\s+(\S+))?$/u.exec(args.trim());
			if (stopArg) {
				ctx.ui.notify(stopArg[1] ? await stopJob(stopArg[1], ctx) : "pi-guard: /guard stop <id> (see /guard jobs)", "info");
				refreshStatus(ctx);
				return;
			}
			if (args.trim() === "reload") {
				st.load();
				ctx.ui.notify(`pi-guard: reloaded ${st.all().length} rules${st.warnings.length ? `, ${st.warnings.length} warnings` : ""}`, "info");
				return;
			}
			if (args.trim() === "stats") {
				ctx.ui.notify(statsText(logEntries(ctx.sessionManager.getBranch())), "info");
				return;
			}
			if (ctx.mode === "tui" && args.trim() !== "list") return manager(ctx);
			const lines = st.all().map((r) => `[${r.source ?? r.scope}] ${describe(r.rule)}`);
			lines.push(...st.allScripts().map((entry) => formatScriptLine(entry, e)));
			lines.push(...folderOptions(e, mon).map((option) => option.description));
			const refusal = folderTrustRefusal(e);
			if (refusal) lines.push(refusal);
			if (mon.taint) lines.push(`session tainted: ${mon.taint}`);
			if (mon.untrusted) lines.push(`session read third-party content: ${mon.untrusted.source}`);
			lines.push(...st.warnings.map((w) => `warning: ${w}`));
			ctx.ui.notify(lines.join("\n") || "pi-guard: no saved rules", "info");
		},
	};
	pi.registerCommand("guard", command);
	pi.registerCommand("pi-guard", { ...command, description: "Alias of /guard" });
}
