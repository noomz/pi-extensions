/**
 * Decision log: one pi-guard session entry per gated call, and the /guard stats
 * summary read back from the current branch.
 */
import { createHash } from "node:crypto";
import { redact } from "./context.ts";
import type { Decision, Owed, Stage, Verdict } from "./decide.ts";
import { type Env, tagsOf } from "./effects.ts";
import { allowCovers } from "./grants.ts";
import { describe, matches, type Rule, type Subject } from "./rules.ts";
import type { Request } from "./request.ts";
import { extractScript } from "./scripts.ts";
import { type ShadowInput, type ShadowRecord, shadowOf } from "./shadow.ts";
import type { BoundaryFolder, BoundaryShadow } from "./boundary.ts";
import type { BoxCost } from "./box/cost.ts";
import type { DenialRecord, Wall } from "./box/types.ts";
import type { AskResult } from "./ui.ts";

export const LOG_TYPE = "pi-guard";

/** What the user picked on the ask card; absent when no card was shown. */
export type UserChoice = "folder" | "once" | "session" | "project" | "global" | "deny" | "cancel" | "clear" | "egress" | "box-once" | "box-always";

/**
 * One unit of a request: one pipeline (commands sharing a pipeId) or one simple command, with every alt cwd copy of it.
 * role: a saved allow rule covers every command (rule names it), every command is read-only, or it needs a decision.
 */
export interface UnitRecord {
	programs: string[];
	cwd: string | null;
	host?: string;
	/** The script file the unit runs, or the file an edit/write targets. */
	file?: string;
	role: "rule" | "readonly" | "needs";
	rule?: string;
}

/** The path a gated call took: refused before any card, allowed with no card, boxed, re-boxed after a wall card, or carded. */
export type Route = "block" | "auto" | "box" | "wall" | "card";

/** How an allowed call ended: it ran, it started and was stopped, or it never started. */
export type RunStatus = "ran" | "aborted" | "not-run";

export interface LogEntry {
	v: 1;
	tool: string;
	/** pi's id for the call; a boxed run's box-result entry carries the same one. */
	toolCallId?: string;
	/** Programs of a bash call, in order, repeats kept. */
	programs?: string[];
	/** Redacted label, at most SUMMARY_MAX chars. */
	summary: string;
	stage: Stage;
	/** The pipeline's verdict before any ask. */
	guard: Verdict;
	outcome: "allow" | "block";
	/** Why the pipeline decided as it did (redacted, at most SUMMARY_MAX chars). */
	reason?: string;
	/** What marked the session as having read a secret, when it is marked. */
	taint?: string;
	user?: UserChoice;
	jev?: { choice?: string; probabilities?: Record<string, number>; ms: number; error?: string };
	/** Time the ask card was open. */
	askMs?: number;
	/** Time from the tool_call event to the guard's answer, ask included. */
	ms: number;
	/** The guard threw; the call's fate is up to pi. */
	error?: string;
	/**
	 * The call ran in the OS sandbox (stage "box"): the backend, the checkpoints taken before it, whether it was boxed only
	 * because an earlier boxed run may have changed the code it runs, and the roots it could write (none: a read-only box;
	 * absent in entries from before per-run roots).
	 */
	box?: { backend: string; checkpoints: string[]; follows: boolean; from: Stage; roots?: string[] };
	units?: UnitRecord[];
	/** The card shown: its reason text (redacted, clipped), the answer, and how long it was open. */
	card?: { text: string; answer: UserChoice; askMs: number };
	/** What the whole request was owed, computed once before any route (decide.ts owedOf). */
	owed?: Owed;
	/** SPEC-decidable V29: commands sent to the classifier only because an exact rule no longer covers them. */
	disclosed?: string[];
	route?: Route;
	/** Same for every retry of the same call text in the same cwd: tool, label and cwd hashed. */
	retry?: string;
	/** Kept answers actually written, merged from the run-end entry (SPEC-decidable V21: only once the call ran). */
	saved?: string[];
	/** Why the sandbox did not take an asked (or must-box) bash call. */
	boxNot?: string;
	/** Merged from the call's run-end entry by logEntries. */
	status?: RunStatus;
	/** SPEC-boundary I.wall (T22): merged from the call's wall-card entry by logEntries. */
	cards?: WallCardRecord[];
	/** T23 (I.door): the run's door calls, merged from its door entries by logEntries. */
	door?: DoorEntry["door"][];
	/** A box checkpoint that failed after the call was allowed (deferred, same batch): the command did not run. */
	checkpointFailed?: string;
	/** SPEC-decidable I.shadow (T13): what the proposed pipeline would have done; absent when it could not be computed. */
	shadow?: ShadowRecord;
	/**
	 * SPEC-decidable I.shadow, boundary shadow (T21): what the call would cross under the session-boundary redesign and the
	 * cards that would cost. Predicted at tool_call for a call not boxed; logEntries puts a boxed run's observed one here.
	 */
	boundary?: BoundaryShadow;
}

/** Logged when an allowed gated call ends, under the same toolCallId. Has no `v`; logEntries merges it into the LogEntry. */
export interface RunEndEntry {
	type: "run-end";
	toolCallId: string;
	status: RunStatus;
	checkpointFailed?: string;
	/** SPEC-decidable V21: kept answers written when the call ended having run; none otherwise. */
	saved?: string[];
}

/** SPEC-boundary I.wall (T22): one wall card shown at a boxed run's tool_result. */
export interface WallCardRecord {
	key: string;
	/** The card's title. */
	text: string;
	/** door (T23 P2.4): a socket card's door per call. */
	answer: "no" | "once" | "session" | "machine" | "door" | "waiting" | "aborted" | "no-ui" | "refused-before" | "over-cap";
	/** From the card drawn to the answer (ms); absent when no card was drawn. */
	askMs?: number;
	/** From the end of the run to the card drawn (ms). */
	wallCardMs?: number;
	/** T23 (I.door): a door card's kind; absent for a wall card about a folder or protected path. */
	/** T24 P3.2: "door-job": a door job's card (Once or No, every time). */
	kind?: "door" | "helper" | "builtin" | "socket" | "machine" | "door-job";
}

/** T23 (I.door): one door call of a boxed run, logged when it ends, under the run's toolCallId; logEntries merges it into door. Has no `v`. */
export interface DoorEntry {
	type: "door";
	toolCallId: string;
	door: { program: string; args: string[]; answer: string; exit: number; ms: number; why?: string };
}

/** Logged after a boxed run's wall cards, under the same toolCallId; logEntries merges cards into the LogEntry. Has no `v`. */
export interface WallCardEntry {
	type: "wall-card";
	toolCallId: string;
	cards: WallCardRecord[];
}

/** SPEC-boundary I.boundary (T22): the session's folders, logged at each session_start. Has no `v`; logEntries and stats skip it. */
export interface BoundaryEntry {
	type: "boundary";
	folders: BoundaryFolder[];
	off: boolean;
	at: string;
}

/**
 * SPEC-boundary I.wall, I.keep, V21 (T22, P1.4): a wall card's session answer or refusal, written into the session so a
 * resumed or forked branch gets it back at session_start. A once answer writes none. Never a standing answer. Has no `v`.
 */
export interface AnswerEntry {
	type: "answer";
	key: string;
	/** T23 P2.4: socket: a unix socket answered for the session (builds before P2.4 skip the kind). */
	kind: "folder" | "protected" | "socket";
	path: string;
	scope: "session" | "refused";
	undo: boolean;
	/** The real path of the folder pi started in when the card was answered: a resume elsewhere replays none (G-P1.4-4). */
	root: string;
	at: string;
}

/** The entry a card answer leaves in the session: session and no only. */
export function answerEntry(a: { key: string; kind: "folder" | "protected" | "socket"; path: string; undo: boolean; root: string }, answer: "once" | "session" | "no", at = new Date().toISOString()): AnswerEntry | undefined {
	if (answer === "once") return undefined;
	return { type: "answer", key: a.key, kind: a.kind, path: a.path, scope: answer === "session" ? "session" : "refused", undo: a.undo, root: a.root, at };
}

/**
 * SPEC-boundary I.boundary, I.keep (T23 P2.2, Open question 23): a door card's session answer (a built-in exact call or a
 * machine) or refusal, written into the session; a resumed branch gets it back only after replayableDoorAnswer re-checks
 * it. Never standing. Has no `v`; builds before P2.2 skip its type.
 */
export type DoorAnswerWhat = { key: string; scope: "session" | "refused" } & ({ kind: "builtin"; argv: string[]; where?: string } | { kind: "machine"; machine: string } | { kind: "other" });
export type DoorAnswerEntry = { type: "door-answer"; root: string; at: string } & DoorAnswerWhat;

/** The branch's door answer entries, in order; one with a wrong shape is skipped. */
export function doorAnswerEntries(branch: readonly unknown[]): DoorAnswerEntry[] {
	const out: DoorAnswerEntry[] = [];
	for (const raw of branch) {
		const c = raw as { type?: unknown; customType?: unknown; data?: Record<string, unknown> } | null;
		const d = c?.type === "custom" && c.customType === LOG_TYPE ? c.data : undefined;
		if (!d || typeof d !== "object" || d.type !== "door-answer" || typeof d.key !== "string") continue;
		if (d.scope !== "session" && d.scope !== "refused") continue;
		const base = { type: "door-answer" as const, key: d.key, scope: d.scope as "session" | "refused", root: typeof d.root === "string" ? d.root : "", at: typeof d.at === "string" ? d.at : "" };
		if (d.kind === "builtin" && Array.isArray(d.argv) && d.argv.every((a) => typeof a === "string")) out.push({ ...base, kind: "builtin", argv: d.argv as string[], ...(typeof d.where === "string" ? { where: d.where } : {}) });
		else if (d.kind === "machine" && typeof d.machine === "string") out.push({ ...base, kind: "machine", machine: d.machine });
		else if (d.kind === "other" && d.scope === "refused") out.push({ ...base, kind: "other" });
	}
	return out;
}

/** The branch's answer entries, in order; one with a wrong shape (a hand-edited or newer session) is skipped. */
export function answerEntries(branch: readonly unknown[]): AnswerEntry[] {
	const out: AnswerEntry[] = [];
	for (const raw of branch) {
		const c = raw as { type?: unknown; customType?: unknown; data?: Partial<AnswerEntry> } | null;
		const d = c?.type === "custom" && c.customType === LOG_TYPE ? c.data : undefined;
		if (!d || typeof d !== "object" || d.type !== "answer") continue;
		if (d.kind !== "folder" && d.kind !== "protected" && d.kind !== "socket") continue;
		if (typeof d.key !== "string" || !d.key.startsWith(`${d.kind}:`) || typeof d.path !== "string" || !d.path.startsWith("/")) continue;
		if (d.scope !== "session" && d.scope !== "refused") continue;
		out.push({ type: "answer", key: d.key, kind: d.kind, path: d.path, scope: d.scope, undo: d.undo === true, root: typeof d.root === "string" ? d.root : "", at: typeof d.at === "string" ? d.at : "" });
	}
	return out;
}

/** Logged at tool_result for a boxed call, under the same toolCallId as its LogEntry. Has no `v`, so stats skip it. */
export interface BoxResultEntry {
	type: "box-result";
	toolCallId: string;
	walls: Wall[];
	held: Wall[];
	conflicts: string[];
	tampered: boolean;
	/** SPEC-decidable V22: the command never ran (release failed, gave up waiting, stopped before release). */
	notRun?: string;
	/** SPEC-boundary T21: the kernel records of the run's window (refused reads, execs, Mach lookups, marked writes). Log only. */
	recorded?: DenialRecord[];
	/** Gemini review G9: log-only records past the watch's cap were dropped from recorded (walls never are). */
	recordsTruncated?: true;
	/** SPEC-decidable I.shadow (T21): the boundary shadow observed from recorded; logEntries merges it into the LogEntry. */
	boundary?: BoundaryShadow;
	/** SPEC-boundary T21: how long the run's buildPolicy took (ms). Its cost is measured here, never by the box-cost probe. */
	policyMs?: number;
	/** SPEC-boundary I.job (T24): the job this run left running (its id). */
	job?: string;
	/** T24 (review G1 F5.4): the scan at the call's end failed. */
	jobScan?: "failed";
	/** T24 (D7): what the walks of running jobs did after this call (logged on the call whose tool_result checked them). */
	jobWalls?: Wall[];
}

/** SPEC-boundary I.job, V39 (T24): a job's life, for T26's report. Has no `v`; logEntries and stats skip it. */
export interface JobEntry {
	type: "job";
	event: "start" | "end" | "stopped" | "left" | "adopted";
	id: string;
	kind: "box" | "door";
	runId: string;
	command: string;
	pids: number[];
	why?: string;
	at: string;
}

/** SPEC-boundary V39 (T24): the jobs a session end stopped, and the pids still running after it (empty when all ended). */
export interface JobsEndEntry {
	type: "jobs-end";
	reason: string;
	stopped: string[];
	left: number[];
	at: string;
}

/**
 * SPEC-boundary T21: logged after the tool_result of a sampled host bash call. What a box start and a checkpoint check
 * would have cost it (cost.ts), or why the probe skipped. Has no `v`; logEntries and stats skip it.
 */
export type BoxCostEntry = { type: "box-cost"; toolCallId: string } & (BoxCost | { skipped: string });

const SUMMARY_MAX = 200;

export function userChoice(r: AskResult | undefined): UserChoice {
	if (!r || (r.kind === "deny" && r.cancelled)) return "cancel";
	if (r.kind === "deny") return "deny";
	if (r.kind === "save" || r.kind === "save-script") return r.where;
	return r.kind;
}

const clip = (s: string) => (s.length > SUMMARY_MAX ? `${s.slice(0, SUMMARY_MAX - 1)}…` : s);

/** Same text, same cwd, same id: lets a log reader group an agent's retries of one call. */
export function retryId(tool: string, label: string, cwd: string): string {
	return createHash("sha256").update(`${tool}\0${label}\0${cwd}`).digest("hex").slice(0, 12);
}

function scriptFile(s: Subject, env: Env): string | undefined {
	if (s.tool !== "bash") return s.path;
	if (s.host !== undefined) return undefined;
	try {
		const t = extractScript(s.cmd, env);
		return t ? (t.realPath ?? t.invocationPath) : undefined;
	} catch {
		return undefined;
	}
}

/**
 * One record per unit of the call, from the decision's subjects. Rules: the saved rules. A subject an ask or deny rule
 * matches is never covered; the covering rule is named from d.matched when the decision used one. A command on a host is
 * never read-only here: whether the host is trusted is a rule's to say (decide.ts host-trust), so it is covered or needs.
 */
export function unitRecords(req: Request, d: Decision, env: Env, rules: readonly Rule[]): UnitRecord[] {
	const allow = rules.filter((r) => r.effect === "allow");
	const held = rules.filter((r) => r.effect !== "allow");
	const used = (d.matched ?? []).filter((r) => r.effect === "allow");
	const cover = (s: Subject) => (held.some((r) => matches(r, s, env)) ? undefined : (used.find((r) => allowCovers(r, s, env)) ?? allow.find((r) => allowCovers(r, s, env))));
	return req.units.filter((u) => u.subjects.length > 0).map((u) => {
		const group = u.subjects;
		const first = group[0];
		const covering = group.map(cover);
		const readonly = group.every((s) => s.tool === "bash" && s.host === undefined && !s.cmd.dynamic && tagsOf(s.cmd, env).has("readonly"));
		const role: UnitRecord["role"] = covering.every((r) => r) ? "rule" : readonly ? "readonly" : "needs";
		const file = group.map((s) => scriptFile(s, env)).find((f) => f !== undefined);
		const host = first.tool === "bash" ? first.host : undefined;
		return {
			programs: group.map((s) => (s.tool === "bash" ? s.cmd.program : s.tool)),
			cwd: first.tool === "bash" ? first.cmd.cwd : null,
			...(host !== undefined ? { host } : {}),
			...(file !== undefined ? { file: clip(redact(file)) } : {}),
			role,
			...(role === "rule" && covering[0] ? { rule: clip(redact(describe(covering[0]))) } : {}),
		};
	});
}

export function logEntry(a: {
	tool: string;
	toolCallId?: string;
	label: string;
	d?: Decision;
	/** Overrides d.stage for the log only (stage "box"). */
	stage?: Stage;
	outcome: "allow" | "block";
	user?: UserChoice;
	askMs?: number;
	error?: string;
	taint?: string | null;
	ms: number;
	box?: LogEntry["box"];
	/** With a request, env and rules, the entry records the call's units. */
	request?: Request;
	owed?: Owed;
	env?: Env;
	rules?: readonly Rule[];
	cwd?: string;
	cardText?: string;
	route?: Route;
	boxNot?: string;
	/** SPEC-decidable I.shadow: with request, owed, env and route, the entry carries the proposed pipeline's result. */
	shadow?: Pick<ShadowInput, "input" | "seen" | "sizeOf">;
	/** SPEC-decidable I.shadow (T21): the predicted boundary shadow, logged as given. */
	boundary?: BoundaryShadow;
}): LogEntry {
	const { d } = a;
	const programs = d?.parsed ? d.parsed.commands.map((c) => c.program) : undefined;
	let units: UnitRecord[] | undefined;
	try {
		units = d && a.env && a.request ? unitRecords(a.request, d, a.env, a.rules ?? []) : undefined;
	} catch {
		// The record never breaks the gate: an entry without units.
	}
	let shadow: ShadowRecord | undefined;
	try {
		if (a.shadow && a.request && a.owed && a.env && a.route) {
			const env = a.env;
			const subjects = a.request.units.flatMap((u) => u.subjects);
			const codeFiles = subjects.filter((s) => s.tool === "bash").map((s) => scriptFile(s, env)).filter((f): f is string => f !== undefined);
			const roles = units?.map((u) => u.role) ?? a.request.units.map(() => "needs" as const);
			shadow = shadowOf({ ...a.shadow, req: a.request, owed: a.owed, env, route: a.route, outcome: a.outcome, boxRoots: a.box?.roots, roles, codeFiles });
		}
	} catch {
		// Shadow only: an entry without it, never a changed gate (I.shadow: no action taken).
	}
	const label = redact(a.label);
	return {
		v: 1,
		tool: a.tool,
		...(a.toolCallId ? { toolCallId: a.toolCallId } : {}),
		...(programs?.length ? { programs } : {}),
		summary: label.length > SUMMARY_MAX ? `${label.slice(0, SUMMARY_MAX - 1)}…` : label,
		stage: a.stage ?? d?.stage ?? "fallback",
		guard: d?.decision ?? "deny",
		outcome: a.outcome,
		...(d?.reason ? { reason: clip(redact(d.reason)) } : {}),
		...(a.taint ? { taint: clip(redact(a.taint)) } : {}),
		...(a.user ? { user: a.user } : {}),
		...(d?.jev ? { jev: { choice: d.jev.choice, probabilities: d.jev.probabilities, ms: Math.round(d.jev.latencyMs), ...(d.jev.error ? { error: d.jev.error } : {}) } } : {}),
		...(a.askMs !== undefined ? { askMs: Math.round(a.askMs) } : {}),
		ms: Math.round(a.ms),
		...(a.error ? { error: a.error.slice(0, SUMMARY_MAX) } : {}),
		...(a.box ? { box: a.box } : {}),
		...(units?.length ? { units } : {}),
		...(a.cardText !== undefined && a.user ? { card: { text: clip(redact(a.cardText)), answer: a.user, askMs: Math.round(a.askMs ?? 0) } } : {}),
		...(a.owed ? { owed: a.owed } : {}),
		...(d?.disclosed?.length ? { disclosed: d.disclosed.map((s) => clip(redact(s))) } : {}),
		...(a.route ? { route: a.route } : {}),
		...(a.cwd !== undefined ? { retry: retryId(a.tool, a.label, a.cwd) } : {}),
		...(a.boxNot ? { boxNot: clip(redact(a.boxNot)) } : {}),
		...(shadow ? { shadow } : {}),
		...(a.boundary ? { boundary: a.boundary } : {}),
	};
}

export function runEndEntry(toolCallId: string, status: RunStatus, checkpointFailed?: string, saved?: readonly string[]): RunEndEntry {
	return {
		type: "run-end",
		toolCallId,
		status,
		...(checkpointFailed ? { checkpointFailed: clip(redact(checkpointFailed)) } : {}),
		...(saved?.length ? { saved: saved.map((s) => clip(redact(s))) } : {}),
	};
}

/**
 * The branch's LogEntries, each merged with its call's run-end entry: an allowed call that did not run to its start reads
 * outcome "block" (SPEC-decidable V22). A boxed run's observed boundary shadow replaces the entry's own (I.shadow). The
 * stored entries are not changed.
 */
export function logEntries(branch: readonly unknown[]): LogEntry[] {
	const out: LogEntry[] = [];
	const ends = new Map<string, RunEndEntry>();
	const observed = new Map<string, BoundaryShadow>();
	const cards = new Map<string, WallCardRecord[]>();
	const doors = new Map<string, DoorEntry["door"][]>();
	for (const e of branch) {
		const c = e as { type?: string; customType?: string; data?: LogEntry | RunEndEntry | BoxResultEntry | WallCardEntry | DoorEntry };
		if (c.type !== "custom" || c.customType !== LOG_TYPE || !c.data) continue;
		if ("v" in c.data && c.data.v === 1) out.push(c.data);
		else if ("type" in c.data && c.data.type === "run-end") ends.set(c.data.toolCallId, c.data);
		else if ("type" in c.data && c.data.type === "box-result" && c.data.boundary) observed.set(c.data.toolCallId, c.data.boundary);
		// T23: a run's door cards and its wall cards are separate entries: both are kept.
		else if ("type" in c.data && c.data.type === "wall-card" && Array.isArray(c.data.cards)) cards.set(c.data.toolCallId, [...(cards.get(c.data.toolCallId) ?? []), ...c.data.cards]);
		else if ("type" in c.data && c.data.type === "door" && c.data.door) doors.set(c.data.toolCallId, [...(doors.get(c.data.toolCallId) ?? []), c.data.door]);
	}
	return out.map((x) => {
		const boundary = x.toolCallId ? observed.get(x.toolCallId) : undefined;
		const carded = x.toolCallId ? cards.get(x.toolCallId) : undefined;
		const door = x.toolCallId ? doors.get(x.toolCallId) : undefined;
		const e = { ...x, ...(boundary ? { boundary } : {}), ...(carded ? { cards: carded } : {}), ...(door ? { door } : {}) };
		const end = e.toolCallId ? ends.get(e.toolCallId) : undefined;
		if (!end) return e;
		return {
			...e,
			status: end.status,
			...(end.checkpointFailed ? { checkpointFailed: end.checkpointFailed } : {}),
			...(end.saved?.length ? { saved: end.saved } : {}),
			...(end.status === "ran" ? {} : { outcome: "block" as const }),
		};
	});
}

function dur(ms: number): string {
	if (ms < 1000) return `${ms}ms`;
	if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s`;
	const s = Math.round(ms / 1000);
	return `${Math.floor(s / 60)}m${String(s % 60).padStart(2, "0")}s`;
}

const pct = (n: number, of: number) => `${Math.round((100 * n) / of)}%`;

export function statsText(entries: readonly LogEntry[]): string {
	if (!entries.length) return "pi-guard: no gated calls logged in this session";
	const asked = entries.filter((e) => e.user);
	const auto = entries.filter((e) => !e.user && e.outcome === "allow").length;
	const blocked = entries.filter((e) => e.outcome === "block").length;
	const lines = [`pi-guard: ${entries.length} gated calls · ${auto} auto · ${asked.length} asked (${pct(asked.length, entries.length)}) · ${blocked} blocked`];

	const byStage = new Map<string, { n: number; asked: number }>();
	for (const e of entries) {
		const s = byStage.get(e.stage) ?? { n: 0, asked: 0 };
		s.n++;
		if (e.user) s.asked++;
		byStage.set(e.stage, s);
	}
	const stages = [...byStage].sort((a, b) => b[1].n - a[1].n);
	lines.push(`by stage: ${stages.map(([k, s]) => `${k} ${s.n} (${s.asked} asked)`).join(" · ")}`);

	const byProgram = new Map<string, number>();
	for (const e of asked) for (const p of e.programs?.slice(0, 1) ?? [e.tool]) byProgram.set(p, (byProgram.get(p) ?? 0) + 1);
	if (byProgram.size) {
		const top = [...byProgram].sort((a, b) => b[1] - a[1]).slice(0, 5);
		lines.push(`asked most: ${top.map(([p, n]) => `${p} ${n}`).join(" · ")}`);
	}

	const choices = new Map<string, number>();
	for (const e of asked) choices.set(e.user as string, (choices.get(e.user as string) ?? 0) + 1);
	if (choices.size) lines.push(`answers: ${[...choices].map(([c, n]) => `${c} ${n}`).join(" · ")}`);

	const waits = asked.map((e) => e.askMs ?? 0).sort((a, b) => a - b);
	if (waits.length) lines.push(`ask wait: median ${dur(waits[Math.floor((waits.length - 1) / 2)])} · max ${dur(waits[waits.length - 1])}`);
	return lines.join("\n");
}