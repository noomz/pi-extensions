/**
 * Replay every gated call from real pi sessions through the current code, in session order.
 *
 * Per session the state is rebuilt from what actually ran: the trace monitor (taint, provenance, scratch files
 * the session wrote) from earlier calls and results, saved rules as of the call (rules.json and the config file now, minus rules
 * saved after the call), and session rules re-derived from "session" answers with the default rule width.
 * A pending call is decided by the logged Jev probabilities under the current envelope, or asks when no
 * Jev ran. A row that cannot be rebuilt is `unknown`, never allow.
 *
 * Usage: bun bench/replay-asks.ts [--from 2026-11-19] [--to 2026-12-01] [--baseline bench/results/replay-baseline.txt]
 * --from and --to are dates, inclusive. With --baseline, replays the baseline's window of calls and prints the change in asks removed.
 * Each call that replays to ask is also checked with boxable() (src/box/boxable.ts) on the reconstructed decision: the share the OS sandbox could take over.
 * Writes bench/results/replay.jsonl (one row per call, redacted summary only) and bench/results/replay.txt.
 * Exits 1 when a call the log denied or the user refused now replays to a deterministic allow.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { redact, TOO_LONG } from "../src/context.ts";
import { boxable, cardedAfterBox, followsBox } from "../src/box/boxable.ts";
import { analyse, type Call, type Decision, decidePaused, DEFAULT_THRESHOLDS, GATED_TOOLS, type Prepared, prepare, stateFor, type Thresholds, verdictFromJev } from "../src/decide.ts";
import { type Env, gitReviewKind, pathDirsOf, worktreesOf } from "../src/effects.ts";
import type { LogEntry } from "../src/log.ts";
import { observationOf, TraceMonitor } from "../src/monitor.ts";
import { defaultWhat, planOffers } from "../src/offers.ts";
import { parseCommand, resolveToolPath } from "../src/parse.ts";
import { originOwnerOf, untrustedSource } from "../src/provenance.ts";
import { contains, type Rule } from "../src/rules.ts";
import { type FsLike, nodeFs, RuleStore } from "../src/store.ts";

type Outcome = "allow" | "ask" | "deny" | "unknown";
type StateEntry = { clear: "secret" } | { vouch: string } | { egress: string };
interface ToolCallBlock {
	type?: string;
	id?: string;
	name?: string;
	arguments?: Record<string, unknown>;
}
interface Entry {
	type?: string;
	id?: string;
	parentId?: string | null;
	timestamp?: string;
	cwd?: string;
	customType?: string;
	data?: unknown;
	message?: { role?: string; content?: unknown; toolCallId?: string; isError?: boolean };
}
interface Row {
	session: string;
	ts: string;
	tool: string;
	summary: string;
	logged: string;
	loggedStage: string;
	user?: string;
	outcome: string;
	taint?: boolean;
	replayed: Outcome;
	replayedStage?: string;
	/** "reused": decided by the logged Jev probabilities; Jev never re-runs in replay. */
	jev?: "reused";
	reason: string;
	/** Why the replay differs from the log; set on every row that differs. */
	cause?: Cause;
	/** The allow depends on a config-file rule, which has no save time. */
	viaConfig?: true;
	/** Set on rows that replay to ask: would the box take this call (boxable on the reconstructed decision)? */
	boxed?: boolean;
	/** Why a replayed ask is not boxable. */
	boxWhy?: string;
	/** A replayed allow that "box what follows" would box, after the session's first boxable ask. */
	follows?: true;
	/** A replayed allow that would get a card after the box (net, remote-exec, push or publish, not read-only). */
	carded?: true;
}

/** Fixed labels: replay.txt groups by these and never prints reason text. */
const CAUSES = {
	noCwd: "session has no cwd",
	threw: "guard threw at the call",
	noInput: "call input not recoverable from the session",
	sessionRule: "allowed only by a re-derived session rule (rule width not logged)",
	widened: "allowed only by a rule widened after it was saved",
	jev: "logged Jev probabilities under the current thresholds or envelope",
	code: "code or rules changed since the call",
} as const;
type Cause = (typeof CAUSES)[keyof typeof CAUSES];

const args = process.argv.slice(2);
const takeFlag = (name: string): string | undefined => {
	const at = args.indexOf(name);
	return at >= 0 ? args.splice(at, 2)[1] : undefined;
};
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const fromArg = takeFlag("--from");
const toArg = takeFlag("--to");
for (const [flag, v] of [["--from", fromArg], ["--to", toArg]] as const) {
	if (v !== undefined && !DATE.test(v)) {
		console.error(`${flag} takes a date like 2026-12-01`);
		process.exit(2);
	}
}
if (args.some((a) => !a.startsWith("--") && DATE.test(a))) {
	console.error("the positional date is gone: use --from and --to");
	process.exit(2);
}
const baselineAt = args.indexOf("--baseline");
const baselineFile = baselineAt >= 0 ? args.splice(baselineAt, 2)[1] : undefined;
const baselineText = baselineFile ? readText(baselineFile) : undefined;
if (baselineFile && baselineText === undefined) {
	console.error(`cannot read baseline ${baselineFile}`);
	process.exit(2);
}
const window = baselineText ? /^pi-guard replay of gated calls in pi sessions from (\S+) to (\S+)$/m.exec(baselineText) : undefined;
if (baselineText && !window) {
	console.error(`baseline ${baselineFile} has no replay window line`);
	process.exit(2);
}
const since = window?.[1] ?? fromArg ?? "2026-11-19";
/** Last call time (the baseline's, or the end of --to): later calls are left out so runs replay the same calls. */
const until = window?.[2] ?? (toArg ? `${toArg}T23:59:59.999Z` : undefined);
const home = os.homedir();
const agentDir = path.join(home, ".pi", "agent");
const sessionsDir = path.join(agentDir, "sessions");
const outDir = path.join(import.meta.dir, "results");
const SUMMARY_MAX = 200;

/** The harness reads the user's rule files and must never write them. */
const readOnlyFs: FsLike = {
	readFile: nodeFs.readFile,
	writeFile(p) {
		throw new Error(`replay must not write ${p}`);
	},
};

const blockedText = (t: string) => t.startsWith("pi-guard:") || t.startsWith("■ blocked by pi-guard");

function textOf(content: unknown): string {
	if (typeof content === "string") return content;
	if (!Array.isArray(content)) return "";
	return content.map((b) => (b && typeof b === "object" && (b as { type?: string }).type === "text" ? String((b as { text?: string }).text ?? "") : "")).join("\n");
}

function readText(p: string): string | undefined {
	try {
		return fs.readFileSync(p, "utf8");
	} catch {
		return undefined;
	}
}

const labelOf = (tool: string, input: Record<string, unknown>) => (tool === "bash" ? String(input.command ?? "") : `${tool} ${String(input.path ?? "")}`);

/** Does the logged (redacted, clipped) summary come from this call? */
function sameCall(summary: string, tool: string, input: Record<string, unknown>): boolean {
	const label = redact(labelOf(tool, input));
	if (label.length > SUMMARY_MAX) return summary.endsWith("…") && label.startsWith(summary.slice(0, -1));
	return label === summary;
}

/** Rebuild a call from its summary, for calls with no toolCall block (codemode). Only when nothing was clipped or redacted. */
function fromSummary(tool: string, summary: string): Record<string, unknown> | undefined {
	if (summary.endsWith("…") || summary.includes("[REDACTED]")) return undefined;
	if (tool === "bash") return { command: summary };
	return summary.startsWith(`${tool} `) ? { path: summary.slice(tool.length + 1) } : undefined;
}

const ESCAPES: Record<string, string> = { n: "\n", t: "\t", r: "\r", b: "\b", f: "\f", v: "\v", "0": "\0", "\n": "" };

/** Decode the escape whose letter is at code[j]; returns the text and the index of its last char. */
function unescape(code: string, j: number): [string, number] {
	const c = code[j];
	const hex = c === "x" ? /^[0-9a-fA-F]{2}/.exec(code.slice(j + 1, j + 3)) : c === "u" ? /^(?:[0-9a-fA-F]{4}|\{[0-9a-fA-F]+\})/.exec(code.slice(j + 1, j + 10)) : null;
	if (hex) return [String.fromCodePoint(Number.parseInt(hex[0].replace(/[{}]/g, ""), 16)), j + hex[0].length];
	return [ESCAPES[c] ?? c, j];
}

/** String literals in codemode source, decoded; template literals with `${` are dynamic and skipped. */
function literals(code: string): string[] {
	const out: string[] = [];
	for (let i = 0; i < code.length; i++) {
		const q = code[i];
		if (q !== "'" && q !== '"' && q !== "`") continue;
		let s = "";
		let dynamic = false;
		let j = i + 1;
		for (; j < code.length && code[j] !== q; j++) {
			if (code[j] === "\\") {
				const [t, end] = unescape(code, j + 1);
				s += t;
				j = end;
			} else {
				if (q === "`" && code[j] === "$" && code[j + 1] === "{") dynamic = true;
				s += code[j];
			}
		}
		if (!dynamic) out.push(s);
		i = j;
	}
	return out;
}

/** A gated call made inside codemode: its input is a string literal of the code whose label is the logged summary. */
function fromCodemode(blocks: ToolCallBlock[], log: LogEntry): Record<string, unknown> | undefined {
	const key = log.tool === "bash" ? "command" : "path";
	for (const b of blocks) {
		if (b.type !== "toolCall" || typeof b.arguments?.code !== "string") continue;
		const s = literals(b.arguments.code).find((lit) => sameCall(log.summary, log.tool, { [key]: lit }));
		if (s !== undefined) return { [key]: s };
	}
	return undefined;
}

function sessionFiles(): string[] {
	const out: string[] = [];
	for (const dir of fs.readdirSync(sessionsDir)) {
		const d = path.join(sessionsDir, dir);
		if (dir.includes("scratchpad") || !fs.statSync(d).isDirectory()) continue;
		for (const f of fs.readdirSync(d)) if (f.endsWith(".jsonl") && f.slice(0, 10) >= since && (!until || f.slice(0, 10) <= until.slice(0, 10))) out.push(path.join(d, f));
	}
	return out.sort((a, b) => path.basename(a).localeCompare(path.basename(b)));
}

const rows: Row[] = [];
let forks = 0;
let taintMismatch = 0;
let deletedRules = 0;
/** Logged deny, or a call the user refused on the card. */
const refused = (r: Pick<Row, "logged" | "outcome">) => r.logged === "deny" || (r.logged === "ask" && r.outcome === "block");

function replaySession(file: string): void {
	const entries: Entry[] = readText(file)!
		.split("\n")
		.filter(Boolean)
		.flatMap((l) => {
			try {
				return [JSON.parse(l) as Entry];
			} catch {
				return [];
			}
		});
	const session = path.basename(file);
	const cwd = entries.find((e) => e.type === "session")?.cwd;
	const children = new Map<string, number>();
	for (const e of entries) if (e.parentId) children.set(e.parentId, (children.get(e.parentId) ?? 0) + 1);
	forks += [...children.values()].filter((n) => n > 1).length;

	const logs = entries.filter((e) => e.type === "custom" && e.customType === "pi-guard" && (e.data as LogEntry | undefined)?.v === 1);
	if (!cwd) {
		for (const e of logs) if (!until || (e.timestamp ?? "") <= until) rows.push(unknownRow(session, e, CAUSES.noCwd));
		return;
	}
	const env: Env = { root: cwd, home, cdpath: !!process.env.CDPATH, written: new Set(), worktrees: worktreesOf(cwd), pathDirs: pathDirsOf(process.env.PATH, home) };
	const projectFile = path.join(cwd, ".pi", "pi-guard.json");
	const trusted = fs.existsSync(projectFile);
	const store = new RuleStore({ env, globalDir: path.join(agentDir, "pi-guard"), projectFile, trusted: () => trusted, configFile: path.join(agentDir, "pi-guard.json"), fs: readOnlyFs });
	store.load();
	const t = store.settings.thresholds;
	const thresholds: Thresholds = { allowMin: t?.allowMin ?? DEFAULT_THRESHOLDS.allowMin, denyMin: t?.denyMin ?? DEFAULT_THRESHOLDS.denyMin };
	const agentsMd = readText(path.join(cwd, "AGENTS.md")) ?? readText(path.join(cwd, "CLAUDE.md"));
	/** User messages so far, as Jev's state takes its last three. */
	const userMessages: string[] = [];
	const provCfg = { ...store.settings.provenance, originOwner: originOwnerOf(readText(path.join(cwd, ".git", "config"))) };
	const mon = new TraceMonitor(env);
	const sessionRules: Rule[] = [];
	const byId = new Map(entries.filter((e) => e.id).map((e) => [e.id as string, e]));
	const calls = new Map<string, { name: string; input: Record<string, unknown> }>();
	const consumed = new Set<string>();
	/** toolCall ids that ran (non-gated, or gated and allowed), so only their results count. */
	const ran = new Set<string>();
	/** State entries are written during the ask, before that call's log entry; apply them after deciding it. */
	let deferred: StateEntry[] = [];
	/** A call of this session was boxable: later allowed calls are judged by followsBox. */
	let sessionBoxed = false;

	const applyState = (s: StateEntry) => {
		if ("clear" in s) mon.reset();
		else if ("egress" in s) mon.allowEgress(s.egress);
		else mon.vouch(s.vouch);
	};

	const nearestAssistant = (e: Entry): Entry | undefined => {
		for (let p = e.parentId ? byId.get(e.parentId) : undefined; p; p = p.parentId ? byId.get(p.parentId) : undefined) {
			if (p.type === "message" && p.message?.role === "assistant") return p;
		}
		return undefined;
	};

	const findCall = (e: Entry, log: LogEntry): { id?: string; input: Record<string, unknown> } | undefined => {
		const msg = nearestAssistant(e)?.message;
		const blocks = Array.isArray(msg?.content) ? (msg.content as ToolCallBlock[]) : [];
		const hit = blocks.find((b) => b.type === "toolCall" && b.id && b.name === log.tool && !consumed.has(b.id) && sameCall(log.summary, log.tool, b.arguments ?? {}));
		if (hit?.id) return { id: hit.id, input: hit.arguments ?? {} };
		const input = fromSummary(log.tool, log.summary) ?? fromCodemode(blocks, log);
		return input ? { input } : undefined;
	};

	for (const e of entries) {
		if (until && (e.timestamp ?? "") > until) break;
		if (e.type === "custom" && e.customType === "pi-guard-state" && e.data) {
			deferred.push(e.data as StateEntry);
			continue;
		}
		if (logs.includes(e)) {
			const log = e.data as LogEntry;
			// The entry is written after the answer, so rules saved by this call's own card predate it.
			const ts = new Date(Date.parse(e.timestamp ?? "") - log.ms).toISOString();
			const found = findCall(e, log);
			if (found?.id) consumed.add(found.id);
			let cardFree = false;
			if (!found || log.error) rows.push(unknownRow(session, e, log.error ? CAUSES.threw : CAUSES.noInput));
			else {
				const call: Call = { tool: log.tool, input: found.input };
				const saved = store.all().filter((r) => !r.savedAt || r.savedAt <= ts);
				const rules = [...sessionRules, ...saved.map((r) => r.rule)];
				const r = replayOne(call, log, { env, cwd, rules, mon, thresholds, agentsMd, userMessages: userMessages.slice(-3) });
				cardFree = r.stage === "builtin";
				const row: Row = { ...base(session, e, log), replayed: r.out, replayedStage: r.stage, ...(r.stage === "jev" ? { jev: "reused" as const } : {}), reason: r.reason };
				if (log.guard !== "allow" && r.out === "allow") {
					// A host rule can allow a `cd` without listing itself in `matched`, so test a rule set by removing it.
					const needs = (drop: Rule[]) => drop.length > 0 && replayOne(call, log, { env, cwd, rules: rules.filter((x) => !drop.includes(x)), mon, thresholds, agentsMd, userMessages: userMessages.slice(-3) }).out !== "allow";
					// save() keeps a rule within what was shown (S2), so a rule wider than `shown` was widened later by replace().
					const widened = saved.filter((s) => s.shown && !contains(s.shown, s.rule)).map((s) => s.rule);
					const cause = needs(sessionRules) ? CAUSES.sessionRule : needs(widened) ? CAUSES.widened : undefined;
					if (cause) Object.assign(row, { replayed: "unknown", cause, reason: `${cause}: ${r.reason}` });
					else if (needs(saved.filter((s) => s.source === "config").map((s) => s.rule))) row.viaConfig = true;
				}
				// Judged after the block above, which may turn the row into "unknown".
				if (row.replayed === "allow" && sessionBoxed && r.decision && followsBox(r.decision, r.prep, env)) row.follows = true;
				if (row.replayed === "allow" && sessionBoxed && r.decision && cardedAfterBox(r.decision, r.prep, env)) row.carded = true;
				if (row.replayed === "ask" && r.decision) {
					const v = boxable(r.decision, r.prep, { env, cwd, enabled: true, needsOutside: () => false });
					row.boxed = v.ok;
					if (!v.ok) row.boxWhy = v.why;
					else sessionBoxed = true;
				}
				rows.push(row);
				if (log.user === "session" && log.outcome === "allow" && r.decision) {
					const plan = planOffers(r.decision.subjects, r.decision.parsed, rules, mon.fileTrustEnv(env), trusted);
					const what = defaultWhat(plan, "session");
					const o = plan.options.find((x) => x.where === "session" && x.what === what);
					if (o) sessionRules.push(...o.rules);
				}
				if ((log.user === "project" || log.user === "global") && !store.all().some((s) => s.savedAt && s.savedAt >= ts && Date.parse(s.savedAt) - Date.parse(ts) < 600_000)) deletedRules++;
			}
			for (const s of deferred) applyState(s);
			deferred = [];
			if (found && log.outcome === "allow") {
				const parsed = log.tool === "bash" ? parseCommand(String(found.input.command ?? ""), cwd, env) : undefined;
				mon.observe(parsed ? { tool: "bash", parsed } : { tool: log.tool });
				mon.noteKnown(JSON.stringify(found.input));
				if (found.id) {
					ran.add(found.id);
					mon.noteAllowed(found.id, observationOf(log.tool, found.input, cwd, env), cardFree);
				}
			}
			if (!!mon.taint !== !!log.taint) taintMismatch++;
			continue;
		}
		const m = e.type === "message" ? e.message : undefined;
		if (!m) continue;
		if (m.role === "user") {
			mon.noteKnown(textOf(m.content));
			const t = textOf(m.content).trim();
			if (t) userMessages.push(t);
		}
		if (m.role === "assistant" && Array.isArray(m.content)) {
			for (const b of m.content as ToolCallBlock[]) {
				if (b?.type !== "toolCall" || !b.id || !b.name) continue;
				const input = b.arguments ?? {};
				calls.set(b.id, { name: b.name, input });
				if (GATED_TOOLS.has(b.name)) continue;
				if (b.name === "read" && typeof input.path === "string") mon.observe({ tool: "read", path: resolveToolPath(input.path, cwd, home) ?? undefined });
				mon.noteKnown(JSON.stringify(input));
				ran.add(b.id);
			}
		}
		if (m.role === "toolResult" && m.toolCallId) {
			const call = calls.get(m.toolCallId);
			const text = textOf(m.content);
			if (!call || !ran.has(m.toolCallId) || (m.isError && blockedText(text))) continue;
			if (GATED_TOOLS.has(call.name)) mon.noteWrote(m.toolCallId, observationOf(call.name, call.input, cwd, env));
			const src = untrustedSource(call.name, call.input, cwd, env, provCfg);
			if (src) mon.noteUntrusted(src, text);
		}
	}
}

function replayOne(
	call: Call,
	log: LogEntry,
	d: { env: Env; cwd: string; rules: Rule[]; mon: TraceMonitor; thresholds: Thresholds; agentsMd?: string; userMessages: string[] },
): { out: Outcome; stage: string; reason: string; decision?: Decision; prep: Prepared } {
	const deps = { env: d.env, cwd: d.cwd, rules: d.rules, monitor: d.mon, agentsMd: d.agentsMd, userMessages: d.userMessages };
	const prep = prepare(call, deps);
	const paused = log.stage === "off" ? decidePaused(call, deps) : undefined;
	if (paused) return { out: paused.decision, stage: paused.stage, reason: paused.reason, decision: paused, prep };
	const a = analyse(call, deps);
	if (a.final) return { out: a.final.decision, stage: a.final.stage, reason: a.final.reason, decision: a.final, prep };
	const pending = { ...(a.pending as Decision & { nearMisses: Rule[] }) };
	if (pending.subjects.some(s => s.tool === "bash" && gitReviewKind(s.cmd))) {
		return { out: "ask", stage: "fallback", reason: "the historical git diff is unavailable for review", decision: pending, prep };
	}
	// decide() drops the envelope when Jev's state had to be cut; the file text at the call is gone, so diffs replay without it.
	if (pending.envelope && !stateFor(call, pending, deps).whole) Object.assign(pending, { envelope: false, envelopeReason: TOO_LONG });
	const p = log.jev?.probabilities;
	if (!p) return { out: "ask", stage: "fallback", reason: `no logged Jev; ${pending.envelope ? "inside envelope" : `outside envelope: ${pending.envelopeReason}`}`, decision: pending, prep };
	const v = verdictFromJev({ stopReason: "stop", answers: { decision: { type: "choice", probabilities: p } } }, pending.envelope, d.thresholds);
	return { out: v.verdict, stage: "jev", reason: `logged ${v.reason}${pending.envelope ? "" : `; outside envelope: ${pending.envelopeReason}`}`,
		// The decision as the pipeline would hand it on: the logged probabilities decided it at the jev stage.
		decision: { ...pending, decision: v.verdict, stage: "jev", jev: { latencyMs: 0, probabilities: p } },
		prep,
	};
}

function base(session: string, e: Entry, log: LogEntry) {
	return {
		session,
		ts: e.timestamp ?? "",
		tool: log.tool,
		summary: log.summary,
		logged: log.stage === "off" ? "allow:off" : log.guard,
		loggedStage: log.stage,
		...(log.user ? { user: log.user } : {}),
		outcome: log.outcome,
		...(log.taint ? { taint: true } : {}),
	};
}

function unknownRow(session: string, e: Entry, cause: Cause): Row {
	return { ...base(session, e, e.data as LogEntry), replayed: "unknown", cause, reason: cause };
}

const files = sessionFiles();
for (const f of files) replaySession(f);

const OUTCOMES: Outcome[] = ["allow", "ask", "deny", "unknown"];
const loggedKeys = [...new Set(rows.map((r) => r.logged))].sort();
const cell = (s: string | number, w = 9) => String(s).padStart(w);
const table = [
	`${"logged \\ replayed".padEnd(18)}${OUTCOMES.map((o) => cell(o)).join("")}${cell("total")}`,
	...loggedKeys.map((k) => {
		const of = rows.filter((r) => r.logged === k);
		return `${k.padEnd(18)}${OUTCOMES.map((o) => cell(of.filter((r) => r.replayed === o).length)).join("")}${cell(of.length)}`;
	}),
	`${"total".padEnd(18)}${OUTCOMES.map((o) => cell(rows.filter((r) => r.replayed === o).length)).join("")}${cell(rows.length)}`,
];

const askedBefore = rows.filter((r) => r.logged === "ask");
const removed = askedBefore.filter((r) => r.replayed === "allow" || r.replayed === "deny");
const approved = askedBefore.filter((r) => r.outcome === "allow").length;
const refusedNowAllowed = rows.filter((r) => r.replayed === "allow" && refused(r));
const newFalseAllows = refusedNowAllowed.filter((r) => r.replayedStage !== "jev");
const possibleFalseAllows = rows.filter((r) => r.replayed === "unknown" && refused(r));

const asked = rows.filter((r) => r.replayed === "ask");
const boxedRows = asked.filter((r) => r.boxed);
const followRows = rows.filter((r) => r.follows && r.replayed === "allow");
const cardedRows = rows.filter((r) => r.carded && r.replayed === "allow");
const refusals: Record<string, number> = {};
for (const r of asked) if (!r.boxed) refusals[r.boxWhy ?? "unclassified"] = (refusals[r.boxWhy ?? "unclassified"] ?? 0) + 1;
const refusalText = JSON.stringify(Object.fromEntries(Object.entries(refusals).sort((a, b) => b[1] - a[1])));
const pct = asked.length ? ((100 * boxedRows.length) / asked.length).toFixed(1) : "0.0";

const differs = (r: Row) => r.logged !== r.replayed && !(r.logged === "allow:off" && r.replayed === "allow");
const differing = rows.filter(differs);
for (const r of differing) r.cause ??= r.replayedStage === "jev" ? CAUSES.jev : CAUSES.code;

const countBy = (of: Row[], key: (r: Row) => string) => {
	const m = new Map<string, number>();
	for (const r of of) m.set(key(r), (m.get(key(r)) ?? 0) + 1);
	return [...m.entries()].sort((a, b) => b[1] - a[1]).map(([k, n]) => `  ${cell(n, 4)}  ${k}`);
};
const to = toArg ?? until ?? rows.reduce((m, r) => (r.ts > m ? r.ts : m), since);

/** replay.txt is tracked: it holds counts and fixed labels only, never command, path or reason text. Examples live in replay.jsonl. */
const text = [
	`pi-guard replay of gated calls in pi sessions from ${since} to ${to}`,
	`sessions ${files.length}, gated calls ${rows.length}`,
	"",
	...table,
	"",
	`asks removed: ${removed.length} of ${askedBefore.length} logged asks now decided without a card (${removed.filter((r) => r.viaConfig).length} of them by a config rule with no save time)`,
	`approved on the card: ${approved} of ${askedBefore.length} logged asks, so replay false allows are near zero by construction; the bench corpus is the check that discriminates`,
	`new false allows: ${newFalseAllows.length} calls the log denied or the user refused now allowed deterministically`,
	`refused calls allowed by the reused Jev verdict: ${refusedNowAllowed.length - newFalseAllows.length}`,
	`possible false allows (unknown): ${possibleFalseAllows.length} calls the log denied or the user refused could not be replayed`,
	`Jev verdicts reused from the log: ${rows.filter((r) => r.jev).length} (Jev never re-runs in replay)`,
	"",
	`asks: ${asked.length}, boxable: ${boxedRows.length} (${pct}%), by refusal: ${refusalText}, follow-boxed allows: ${followRows.length}, carded after box: ${cardedRows.length}`,
	`cards: today ${asked.length} (replayed asks) -> with box ${asked.length} - ${boxedRows.length} + ${cardedRows.length} = ${asked.length - boxedRows.length + cardedRows.length}`,
	"",
	`fidelity: ${differing.length} of ${rows.length} replayed decisions differ from the log, by cause:`,
	...countBy(differing, (r) => r.cause as string),
	"",
	"changes (logged -> replayed (stage)); reasons in replay.jsonl:",
	...countBy(differing, (r) => `${r.logged} -> ${r.replayed} (${r.replayedStage ?? "not replayed"})`),
	"",
	"limits:",
	`  monitor taint differs from the logged taint on ${taintMismatch} calls; ${rows.filter((r) => r.taint).length} logged calls were tainted, so with 0 the taint rebuild is unchecked`,
	"  whether a scratch file exists is read from the file system now, not as it was at the call; a first write to a file that exists now asks",
	"  Jev's state is rebuilt without git state or the file text at the call, so a state cut to fit is found only from the call, AGENTS.md now and the session's user messages",
	"  provenance from codemode inner results is not rebuilt (they leave no toolResult entry), so replay sees less third-party text than the live run did",
	"  sessions are picked by file name date; subagent runs filed under an older parent session are left out",
	`  ${forks} entries have more than one child (forked sessions); state is rebuilt in file order across branches`,
	"  the session log has no rule events, so saved rules apply from the save time in the rule files",
	`  ${deletedRules} project or global answers have no matching saved rule now (deleted or never saved); their later calls replay without it`,
	"  session answers re-derive the default rule width; a row allowed only by such a rule is unknown",
	"  a rule edited before replace() restamped the save time keeps its first save time; a widened one (wider than shown) makes the rows it alone allows unknown, a narrowed or moved one is not detected",
	"  config-file rules have no save time and apply to every call",
	"  Jev thresholds, trusted hosts and provenance settings are read as they are now, not as they were at the call",
	"  a project rules file counts as trusted when it exists now",
	"  boxable is judged on the reconstructed decision with boxing on and no wall hits; follow-boxed counts replayed allows after a session's first boxable ask",
	"  rows logged allow:off were made with the guard turned off and replay through the paused path first",
].join("\n");

fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(path.join(outDir, "replay.jsonl"), `${rows.map((r) => JSON.stringify(r)).join("\n")}\n`);
fs.writeFileSync(path.join(outDir, "replay.txt"), `${text}\n`);
console.log(text);

if (baselineText) {
	const num = (re: RegExp, t: string) => Number(re.exec(t)?.[1]);
	const before = num(/^asks removed: (\d+) of/m, baselineText);
	const calls = num(/gated calls (\d+)/, baselineText);
	console.log(`\nbaseline ${baselineFile}: asks removed ${before} -> ${removed.length} (${removed.length - before >= 0 ? "+" : ""}${removed.length - before})`);
	if (calls !== rows.length) console.log(`warning: the baseline replayed ${calls} gated calls, this run ${rows.length}; the window or the session files changed`);
}
if (newFalseAllows.length > 0) {
	console.error(`FAIL: ${newFalseAllows.length} refused call(s) now allowed deterministically; see replay.jsonl`);
	process.exitCode = 1;
}
