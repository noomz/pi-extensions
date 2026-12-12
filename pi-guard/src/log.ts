/**
 * Decision log: one pi-guard session entry per gated call, and the /guard stats
 * summary read back from the current branch.
 */
import { redact } from "./context.ts";
import type { Decision, Stage, Verdict } from "./decide.ts";
import type { Wall } from "./box/types.ts";
import type { AskResult } from "./ui.ts";

export const LOG_TYPE = "pi-guard";

/** What the user picked on the ask card; absent when no card was shown. */
export type UserChoice = "folder" | "once" | "session" | "project" | "global" | "deny" | "clear" | "egress" | "box-once" | "box-always";

export interface LogEntry {
	v: 1;
	tool: string;
	/** pi's id for the call; a boxed run's box-result entry carries the same one. */
	toolCallId?: string;
	/** Programs of a bash call, in order, without repeats. */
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
	if (!r || r.kind === "deny") return "deny";
	if (r.kind === "save" || r.kind === "save-script") return r.where;
	return r.kind;
}

const clip = (s: string) => (s.length > SUMMARY_MAX ? `${s.slice(0, SUMMARY_MAX - 1)}…` : s);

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
}): LogEntry {
	const { d } = a;
	const programs = d?.parsed ? [...new Set(d.parsed.commands.map((c) => c.program))] : undefined;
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
	};
}

export function logEntries(branch: readonly unknown[]): LogEntry[] {
	const out: LogEntry[] = [];
	for (const e of branch) {
		const c = e as { type?: string; customType?: string; data?: LogEntry };
		if (c.type === "custom" && c.customType === LOG_TYPE && c.data?.v === 1) out.push(c.data);
	}
	return out;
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
