/**
 * Decision log: one pi-guard session entry per gated call, and the /guard stats
 * summary read back from the current branch.
 */
import { createHash } from "node:crypto";
import { redact } from "./context.ts";
import type { Decision, Stage, Verdict } from "./decide.ts";
import { type Env, tagsOf } from "./effects.ts";
import { describe, matches, type Rule, type Subject } from "./rules.ts";
import { extractScript } from "./scripts.ts";
import type { Wall } from "./box/types.ts";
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

/**
 * What the whole request was owed before any route, read from the Decision (until the Owed type of SPEC-decidable I.owed
 * exists): denied, the review the verdict asks for, and what made it so.
 */
export interface OwedRecord {
	denied: boolean;
	review: "none" | "human" | "classifier" | "containment";
	sources: string[];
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
	owed?: OwedRecord;
	route?: Route;
	/** Same for every retry of the same call text in the same cwd: tool, label and cwd hashed. */
	retry?: string;
	/** Kept answers actually written: rules, script pins, egress, folder trust, vouches, box grants. */
	saved?: string[];
	/** Why the sandbox did not take an asked (or must-box) bash call. */
	boxNot?: string;
	/** Merged from the call's run-end entry by logEntries. */
	status?: RunStatus;
	/** A box checkpoint that failed after the call was allowed (deferred, same batch): the command did not run. */
	checkpointFailed?: string;
}

/** Logged when an allowed gated call ends, under the same toolCallId. Has no `v`; logEntries merges it into the LogEntry. */
export interface RunEndEntry {
	type: "run-end";
	toolCallId: string;
	status: RunStatus;
	checkpointFailed?: string;
}

/** Logged at tool_result for a boxed call, under the same toolCallId as its LogEntry. Has no `v`, so stats skip it. */
export interface BoxResultEntry {
	type: "box-result";
	toolCallId: string;
	walls: Wall[];
	held: Wall[];
	conflicts: string[];
	tampered: boolean;
}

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

/** Subjects grouped into units: an alt copy joins the command before it, a command sharing a pipeId joins its pipeline. */
function unitGroups(subjects: readonly Subject[]): Subject[][] {
	const out: Subject[][] = [];
	let prev: Subject | undefined;
	for (const s of subjects) {
		const joins =
			s.tool === "bash" &&
			prev?.tool === "bash" &&
			(s.cmd.alt === true || (s.cmd.pipeId !== undefined && s.cmd.pipeId === prev.cmd.pipeId));
		if (joins && out.length) out[out.length - 1].push(s);
		else out.push([s]);
		prev = s;
	}
	return out;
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
export function unitRecords(d: Decision, env: Env, rules: readonly Rule[]): UnitRecord[] {
	const allow = rules.filter((r) => r.effect === "allow");
	const held = rules.filter((r) => r.effect !== "allow");
	const used = (d.matched ?? []).filter((r) => r.effect === "allow");
	const cover = (s: Subject) => (held.some((r) => matches(r, s, env)) ? undefined : (used.find((r) => matches(r, s, env)) ?? allow.find((r) => matches(r, s, env))));
	return unitGroups(d.subjects).map((group) => {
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

/**
 * The review the decision asks of the whole request, before a box, wall card or saved rule decides the route. mustBox: an
 * allowed call that may only run in the sandbox (it follows an earlier boxed run).
 */
export function owedOf(d: Decision, o: { mustBox?: boolean; taint?: string | null } = {}): OwedRecord {
	const sources: string[] = [d.stage];
	if (d.envelopeReason) sources.push(clip(redact(d.envelopeReason)));
	if (d.forcedAsk) sources.push("saved ask rule");
	if (d.provenance) sources.push("provenance");
	if (d.scriptChange) sources.push("script-changed");
	if (o.taint) sources.push("taint");
	if (o.mustBox) sources.push("follows box");
	// The monitor's verdict is "deny", but with a UI it is a card (extensions/guard.ts gate): review owed, not a denial.
	const monitor = d.stage === "monitor";
	const review: OwedRecord["review"] =
		d.decision === "ask" || monitor ? "human" : d.decision === "deny" ? "none" : o.mustBox ? "containment" : d.jev ? "classifier" : "none";
	return { denied: d.decision === "deny" && !monitor, review, sources };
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
	/** With env and rules, the entry records the call's units. */
	env?: Env;
	rules?: readonly Rule[];
	cwd?: string;
	cardText?: string;
	route?: Route;
	saved?: string[];
	boxNot?: string;
	mustBox?: boolean;
}): LogEntry {
	const { d } = a;
	const programs = d?.parsed ? d.parsed.commands.map((c) => c.program) : undefined;
	let units: UnitRecord[] | undefined;
	try {
		units = d && a.env ? unitRecords(d, a.env, a.rules ?? []) : undefined;
	} catch {
		// The record never breaks the gate: an entry without units.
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
		...(d ? { owed: owedOf(d, { mustBox: a.mustBox, taint: a.taint }) } : {}),
		...(a.route ? { route: a.route } : {}),
		...(a.cwd !== undefined ? { retry: retryId(a.tool, a.label, a.cwd) } : {}),
		...(a.saved?.length ? { saved: a.saved.map((s) => clip(redact(s))) } : {}),
		...(a.boxNot ? { boxNot: clip(redact(a.boxNot)) } : {}),
	};
}

export function runEndEntry(toolCallId: string, status: RunStatus, checkpointFailed?: string): RunEndEntry {
	return { type: "run-end", toolCallId, status, ...(checkpointFailed ? { checkpointFailed: clip(redact(checkpointFailed)) } : {}) };
}

/**
 * The branch's LogEntries, each merged with its call's run-end entry: an allowed call that did not run to its start reads
 * outcome "block" (SPEC-decidable V22). The stored entries are not changed.
 */
export function logEntries(branch: readonly unknown[]): LogEntry[] {
	const out: LogEntry[] = [];
	const ends = new Map<string, RunEndEntry>();
	for (const e of branch) {
		const c = e as { type?: string; customType?: string; data?: LogEntry | RunEndEntry };
		if (c.type !== "custom" || c.customType !== LOG_TYPE || !c.data) continue;
		if ("v" in c.data && c.data.v === 1) out.push(c.data);
		else if ("type" in c.data && c.data.type === "run-end") ends.set(c.data.toolCallId, c.data);
	}
	return out.map((e) => {
		const end = e.toolCallId ? ends.get(e.toolCallId) : undefined;
		if (!end) return e;
		return {
			...e,
			status: end.status,
			...(end.checkpointFailed ? { checkpointFailed: end.checkpointFailed } : {}),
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
