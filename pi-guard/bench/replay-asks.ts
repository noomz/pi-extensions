/**
 * Replay every gated call from real pi sessions through the current code, in session order.
 *
 * Per session the state is rebuilt from what actually ran: the trace monitor (taint, provenance) from
 * earlier calls and results, saved rules as of the call (rules.json and the config file now, minus rules
 * saved after the call), and session rules re-derived from "session" answers with the default rule width.
 * A pending call is decided by the logged Jev probabilities under the current envelope, or asks when no
 * Jev ran. A row that cannot be rebuilt is `unknown`, never allow.
 *
 * Usage: bun bench/replay-asks.ts [since=2026-11-19]
 * Writes bench/results/replay.jsonl (one row per call, redacted summary only) and bench/results/replay.txt.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { redact } from "../src/context.ts";
import { analyse, type Call, type Decision, decidePaused, DEFAULT_THRESHOLDS, GATED_TOOLS, type Thresholds, verdictFromJev } from "../src/decide.ts";
import type { Env } from "../src/effects.ts";
import type { LogEntry } from "../src/log.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { defaultWhat, planOffers } from "../src/offers.ts";
import { parseCommand, resolveToolPath } from "../src/parse.ts";
import { originOwnerOf, untrustedSource } from "../src/provenance.ts";
import type { Rule } from "../src/rules.ts";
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
	reason: string;
}

const since = process.argv[2] ?? "2026-11-19";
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

const ESCAPES: Record<string, string> = { n: "\n", t: "\t", r: "\r", "0": "\0" };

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
			if (code[j] === "\\") s += ESCAPES[code[++j]] ?? code[j];
			else {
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
		for (const f of fs.readdirSync(d)) if (f.endsWith(".jsonl") && f.slice(0, 10) >= since) out.push(path.join(d, f));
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
		for (const e of logs) rows.push(unknownRow(session, e, "session has no cwd"));
		return;
	}
	const env: Env = { root: cwd, home };
	const projectFile = path.join(cwd, ".pi", "pi-guard.json");
	const trusted = fs.existsSync(projectFile);
	const store = new RuleStore({ env, globalDir: path.join(agentDir, "pi-guard"), projectFile, trusted: () => trusted, configFile: path.join(agentDir, "pi-guard.json"), fs: readOnlyFs });
	store.load();
	const t = store.settings.thresholds;
	const thresholds: Thresholds = { allowMin: t?.allowMin ?? DEFAULT_THRESHOLDS.allowMin, denyMin: t?.denyMin ?? DEFAULT_THRESHOLDS.denyMin };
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
			if (!found || log.error) rows.push(unknownRow(session, e, log.error ? "guard threw" : "no matching tool call"));
			else {
				const call: Call = { tool: log.tool, input: found.input };
				const savedRules = store
					.all()
					.filter((r) => !r.savedAt || r.savedAt <= ts)
					.map((r) => r.rule);
				const rules = [...sessionRules, ...savedRules];
				const r = replayOne(call, log, { env, cwd, rules, mon, thresholds });
				const row: Row = { ...base(session, e, log), replayed: r.out, replayedStage: r.stage, reason: r.reason };
				// A host rule can allow a `cd` without listing itself in `matched`, so test the session rules by removing them.
				const needsSessionRules = () => replayOne(call, log, { env, cwd, rules: savedRules, mon, thresholds }).out !== "allow";
				if (log.guard !== "allow" && r.out === "allow" && sessionRules.length > 0 && needsSessionRules()) {
					row.replayed = "unknown";
					row.reason = `allowed only by a re-derived session rule (rule width not logged): ${r.reason}`;
				}
				rows.push(row);
				if (log.user === "session" && log.outcome === "allow" && r.decision) {
					const plan = planOffers(r.decision.subjects, r.decision.parsed, rules, env, trusted);
					const what = defaultWhat(plan, "session");
					const o = plan.options.find((x) => x.where === "session" && x.what === what);
					if (o) sessionRules.push(...o.rules);
				}
				if ((log.user === "project" || log.user === "global") && !store.all().some((s) => s.savedAt && s.savedAt >= ts && Date.parse(s.savedAt) - Date.parse(ts) < 600_000)) deletedRules++;
			}
			for (const s of deferred) applyState(s);
			deferred = [];
			if (found && log.outcome === "allow") {
				const parsed = log.tool === "bash" ? parseCommand(String(found.input.command ?? ""), cwd, home) : undefined;
				mon.observe(parsed ? { tool: "bash", parsed } : { tool: log.tool });
				mon.noteKnown(JSON.stringify(found.input));
				if (found.id) ran.add(found.id);
			}
			if (!!mon.taint !== !!log.taint) taintMismatch++;
			continue;
		}
		const m = e.type === "message" ? e.message : undefined;
		if (!m) continue;
		if (m.role === "user") mon.noteKnown(textOf(m.content));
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
			const src = untrustedSource(call.name, call.input, cwd, env, provCfg);
			if (src) mon.noteUntrusted(src, text);
		}
	}
}

function replayOne(
	call: Call,
	log: LogEntry,
	d: { env: Env; cwd: string; rules: Rule[]; mon: TraceMonitor; thresholds: Thresholds },
): { out: Outcome; stage: string; reason: string; decision?: Decision } {
	const deps = { env: d.env, cwd: d.cwd, rules: d.rules, monitor: d.mon };
	const paused = log.stage === "off" ? decidePaused(call, deps) : undefined;
	if (paused) return { out: paused.decision, stage: paused.stage, reason: paused.reason, decision: paused };
	const a = analyse(call, deps);
	if (a.final) return { out: a.final.decision, stage: a.final.stage, reason: a.final.reason, decision: a.final };
	const pending = a.pending as Decision;
	const p = log.jev?.probabilities;
	if (!p) return { out: "ask", stage: "fallback", reason: `no logged Jev; ${pending.envelope ? "inside envelope" : `outside envelope: ${pending.envelopeReason}`}`, decision: pending };
	const v = verdictFromJev({ stopReason: "stop", answers: { decision: { type: "choice", probabilities: p } } }, pending.envelope, d.thresholds);
	return { out: v.verdict, stage: "jev", reason: `logged ${v.reason}${pending.envelope ? "" : `; outside envelope: ${pending.envelopeReason}`}`, decision: pending };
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

function unknownRow(session: string, e: Entry, reason: string): Row {
	return { ...base(session, e, e.data as LogEntry), replayed: "unknown", reason };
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
const asksRemoved = askedBefore.filter((r) => r.replayed === "allow" || r.replayed === "deny").length;
const newAllows = rows.filter((r) => r.replayed === "allow" && refused(r));
const possibleFalseAllows = rows.filter((r) => r.replayed === "unknown" && refused(r));

/** Keyed by stage only: replay.txt is tracked and holds no command, path or reason text. Examples live in replay.jsonl. */
const pairs = new Map<string, number>();
for (const r of rows) {
	if (r.logged === r.replayed || (r.logged === "allow:off" && r.replayed === "allow")) continue;
	const k = `${r.logged} -> ${r.replayed} (${r.replayedStage ?? "not replayed"})`;
	pairs.set(k, (pairs.get(k) ?? 0) + 1);
}
const topPairs = [...pairs.entries()].sort((a, b) => b[1] - a[1]);

const text = [
	`pi-guard replay of gated calls in pi sessions since ${since}`,
	`sessions ${files.length}, gated calls ${rows.length}`,
	"",
	...table,
	"",
	`asks removed: ${asksRemoved} of ${askedBefore.length} logged asks now decided without a card`,
	`new allows of calls the log denied or the user refused: ${newAllows.length}`,
	`possible false allows (unknown): ${possibleFalseAllows.length} calls the log denied or the user refused could not be replayed`,
	"",
	"changes (logged -> replayed (stage)); examples in replay.jsonl:",
	...topPairs.map(([k, n]) => `  ${cell(n, 4)}  ${k}`),
	"",
	"limits:",
	`  monitor taint differs from the logged taint on ${taintMismatch} calls; ${rows.filter((r) => r.taint).length} logged calls were tainted, so with 0 the taint rebuild is unchecked`,
	"  provenance from codemode inner results is not rebuilt (they leave no toolResult entry), so replay sees less third-party text than the live run did",
	"  sessions are picked by file name date; subagent runs filed under an older parent session are left out",
	`  ${forks} entries have more than one child (forked sessions); state is rebuilt in file order across branches`,
	`  ${deletedRules} project or global answers have no matching saved rule now (deleted or never saved); their later calls replay without it`,
	"  session answers re-derive the default rule width; a row allowed only by such a rule is unknown",
	"  pending calls reuse the logged Jev probabilities, or ask when Jev did not run then",
	"  rules without savedAt (config file) apply to every call; a project rules file counts as trusted when it exists",
	"  rows logged allow:off were made with the guard turned off and replay through the paused path first",
].join("\n");

fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(path.join(outDir, "replay.jsonl"), `${rows.map((r) => JSON.stringify(r)).join("\n")}\n`);
fs.writeFileSync(path.join(outDir, "replay.txt"), `${text}\n`);
console.log(text);
