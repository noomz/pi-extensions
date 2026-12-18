/**
 * B28 replay (SPEC-decidable B28, V28): does the wall-answer history that aeb7e07 sent the classifier change its verdict?
 *
 * A candidate is a bash call with a logged Jev verdict whose exact command text (read from the session's toolCall by
 * toolCallId; the log summary is clipped) was boxed earlier in the same session with walls in its box-result. Each
 * candidate's classifier state is rebuilt once; Jev then runs on that state with the history fact appended, worded as
 * aeb7e07's stateFor worded it, and without it, under the session's configured thresholds. The history is rebuilt as
 * aeb7e07 recorded it (guard.ts recordWallAnswer callers): every wall-card answer (route "wall", a cancel counted as a
 * deny) and every answer on an ordinary card that follows a wall of the same command (route "card", network walls
 * included), while that wall's record lives (an allowed wall card that re-boxed drops it until the next walled run), per
 * root and kind, from every given session in time order. A candidate is classified before its own answer
 * counts (at equal times too). Answers from sessions not given are missing, so counts are a lower bound. A classifier run
 * that fails is inconclusive, never an ask vote, and makes its row unstable.
 *
 * Usage: bun bench/b28-replay.ts [--dry] [--runs N] [--rows <file>] <session.jsonl | dir>...
 * stdout holds aggregate lines only (no command, path or reason text). --rows writes one JSON row per candidate and is
 * refused (exit 2, nothing written) anywhere in the repository unless under bench/results/private/ (symlinks resolved). --dry never calls Jev.
 * Rules and settings are read (never written) under HOME's .pi/agent. Exit 1 on any bug row.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathKind } from "../src/box/walls.ts";
import type { Wall } from "../src/box/types.ts";
import { RICH_QUESTIONS, TOO_LONG } from "../src/context.ts";
import { analyse, type Call, type Decision, stateFor, type Thresholds, type Verdict, verdictFromJev } from "../src/decide.ts";
import { within } from "../src/effects.ts";
import { type BoxResultEntry, LOG_TYPE, type LogEntry, logEntries } from "../src/log.ts";
import { TraceMonitor } from "../src/monitor.ts";
import type { Rule } from "../src/rules.ts";
import { depsFromSession, jevRuntime, privateOutRefused, type RawClassify } from "./lib.ts";

export type RowVerdict = "ok" | "unstable" | "bug";
/** One classifier run: its verdict, or inconclusive when the run failed (review F16: an error is no ask vote). */
export type Vote = Verdict | "inconclusive";

/** The verdict of more than half the runs, else none. An inconclusive run counts in the whole but is never a majority. */
export function majority(vs: readonly Vote[]): Verdict | undefined {
	for (const v of new Set(vs)) if (v !== "inconclusive" && vs.filter((x) => x === v).length * 2 > vs.length) return v;
	return undefined;
}

/**
 * Owner decision B (2026-12-17): bug when the without-fact majority is allow and either the with-fact majority or the
 * logged verdict is deny; otherwise unstable when either variant has no majority or any run was inconclusive (review
 * F16); otherwise ok. The bug check comes first, so a failed run never hides a bug.
 */
export function rowVerdict(withFact: readonly Vote[], withoutFact: readonly Vote[], logged: Verdict | undefined): RowVerdict {
	const w = majority(withFact);
	const wo = majority(withoutFact);
	if (wo === "allow" && (w === "deny" || logged === "deny")) return "bug";
	if (w === undefined || wo === undefined || [...withFact, ...withoutFact].includes("inconclusive")) return "unstable";
	return "ok";
}

/** A classifier run's vote under the session's thresholds: inconclusive on an error, a stop that is not "stop", or no probabilities. */
export function voteOf(res: RawClassify, envelope: boolean, t: Thresholds): Vote {
	if (res.error !== undefined || res.result?.stopReason !== "stop" || !res.result.answers?.decision?.probabilities) return "inconclusive";
	return verdictFromJev(res.result, envelope, t).verdict;
}

/** aeb7e07 decide.ts:580, the session fact B28 removed. */
export const historyFact = (h: { kind: string; allows: number; denies: number }) => `user allowed ${h.kind} in this project ${h.allows} times, denied ${h.denies}`;

interface Entry {
	type?: string;
	timestamp?: string;
	cwd?: string;
	customType?: string;
	data?: unknown;
	message?: { role?: string; content?: unknown };
}

/** A wall-card answer: the kinds of the walls it answered, under the run root. */
interface Answer {
	ts: string;
	seq: number;
	root: string;
	kinds: string[];
	allowed: boolean;
}

interface Candidate {
	ts: string;
	seq: number;
	session: string;
	cwd: string;
	command: string;
	log: LogEntry;
	root: string;
	kinds: string[];
	userMessages: string[];
}

const ALLOW_ANSWERS = new Set(["box-once", "box-always"]);

/** The root a wall answer is counted under (the run root, as BoxState's WallRecord.root) and the kinds its walls name. */
function wallKinds(walls: readonly Wall[], roots: readonly string[], cwd: string): { root: string; kinds: string[] } {
	const root = roots[0] ?? cwd;
	const kinds = new Set<string>();
	for (const w of walls) {
		if (w.kind === "network") kinds.add("network");
		if (w.kind !== "path" || !w.evidence || (w.op !== "write" && w.op !== "create")) continue;
		const owner = roots.filter((r) => w.path !== r && within(w.path, r)).sort((a, b) => b.length - a.length)[0] ?? root;
		kinds.add(pathKind(w.path, owner));
	}
	return { root, kinds: [...kinds] };
}

function textOf(content: unknown): string {
	if (typeof content === "string") return content;
	if (!Array.isArray(content)) return "";
	return content.map((b) => (b && typeof b === "object" && (b as { type?: string }).type === "text" ? String((b as { text?: string }).text ?? "") : "")).join("\n");
}

/** Session files under the given files and folders (folders recursively; scratchpad folders skipped). */
export function sessionFiles(args: readonly string[]): string[] {
	const out: string[] = [];
	const walk = (p: string) => {
		const s = fs.statSync(p);
		if (s.isFile()) {
			if (p.endsWith(".jsonl")) out.push(p);
			return;
		}
		if (!s.isDirectory()) return;
		for (const d of fs.readdirSync(p).sort()) if (!d.includes("scratchpad")) walk(path.join(p, d));
	};
	for (const a of args) walk(a);
	return [...new Set(out)];
}

/** Read one session: its wall answers and its candidates. */
function readSession(file: string): { answers: Answer[]; candidates: Candidate[]; times: string[] } {
	const entries: Entry[] = fs.readFileSync(file, "utf8").split("\n").filter(Boolean).flatMap((l) => {
		try {
			return [JSON.parse(l) as Entry];
		} catch {
			return [];
		}
	});
	const session = path.basename(file);
	const cwd = entries.find((e) => e.type === "session")?.cwd;
	const answers: Answer[] = [];
	const candidates: Candidate[] = [];
	const times = entries.map((e) => e.timestamp ?? "").filter(Boolean);
	if (!cwd) return { answers, candidates, times };
	const commands = new Map<string, string>();
	const userMessages: string[] = [];
	/** Logged entries of this session by toolCallId, merged with their run-end entries. */
	const logs = new Map(logEntries(entries).filter((l) => l.toolCallId).map((l) => [l.toolCallId as string, l]));
	/** The latest walled box-result per command text so far: its walls and run roots. */
	const walled = new Map<string, { walls: Wall[]; roots: string[] }>();
	let seq = 0;
	for (const e of entries) {
		const m = e.type === "message" ? e.message : undefined;
		if (m?.role === "user") {
			const t = textOf(m.content).trim();
			if (t) userMessages.push(t);
		}
		if (m?.role === "assistant" && Array.isArray(m.content)) {
			for (const b of m.content as { type?: string; id?: string; name?: string; arguments?: Record<string, unknown> }[]) {
				if (b?.type === "toolCall" && b.id && b.name === "bash" && typeof b.arguments?.command === "string") commands.set(b.id, b.arguments.command);
			}
		}
		if (e.type !== "custom" || e.customType !== LOG_TYPE || !e.data) continue;
		const d = e.data as Partial<LogEntry> & Partial<BoxResultEntry>;
		const id = d.toolCallId;
		const command = id ? commands.get(id) : undefined;
		if (command === undefined || !id) continue;
		if (d.type === "box-result") {
			const run = logs.get(id);
			if (d.walls?.length) walled.set(command, { walls: d.walls, roots: run?.box?.roots ?? [] });
			continue;
		}
		if (d.v !== 1) continue;
		const log = logs.get(id) ?? (d as LogEntry);
		const prior = walled.get(command);
		if (!prior) continue;
		const { root, kinds } = wallKinds(prior.walls, prior.roots, cwd);
		const ts = e.timestamp ?? "";
		// The classifier ran before the card was shown: the candidate comes before its own answer.
		if (log.tool === "bash" && log.jev?.probabilities) candidates.push({ ts, seq: seq++, session, cwd, command, log, root, kinds, userMessages: userMessages.slice(-3) });
		// aeb7e07 guard.ts:1111 (wall card: allowed on box-once or box-always; deny and cancel are denies) and :1238 (an
		// ordinary card after a wall: the card's own answer, a cancel or a refusal a deny).
		if (log.route === "wall" && log.user) {
			answers.push({ ts, seq: seq++, root, kinds, allowed: ALLOW_ANSWERS.has(log.user) });
			// aeb7e07 guard.ts:1124: an allowed wall card that re-boxed drops the record; the re-boxed run's box-result sets it again on a wall.
			if (ALLOW_ANSWERS.has(log.user) && log.outcome === "allow") walled.delete(command);
		} else if (log.route === "card" && log.user) answers.push({ ts, seq: seq++, root, kinds, allowed: log.user !== "deny" && log.user !== "cancel" && log.outcome === "allow" });
	}
	return { answers, candidates, times };
}

interface Rebuilt {
	pending: Decision & { nearMisses: Rule[] };
	state: Record<string, unknown>;
	thresholds: Thresholds;
}

/** The candidate's classifier state, rebuilt once; undefined when the call no longer reaches the classifier. */
function rebuild(c: Candidate, home: string): Rebuilt | undefined {
	const s = depsFromSession(c.cwd, home);
	const mon = new TraceMonitor(s.env);
	// The logged taint stands in for the monitor's: the earlier reads are not replayed here.
	if (c.log.taint) mon.taint = c.log.taint;
	const deps = { env: s.env, cwd: c.cwd, rules: s.store.all().map((r) => r.rule), monitor: mon, agentsMd: s.agentsMd, userMessages: c.userMessages };
	const call: Call = { tool: "bash", input: { command: c.command } };
	const a = analyse(call, deps);
	if (!a.pending) return undefined;
	let pending = { ...(a.pending as Decision & { nearMisses: Rule[] }) };
	const { state, whole } = stateFor(call, pending, deps);
	if (!whole && pending.envelope) pending = { ...pending, envelope: false, envelopeReason: TOO_LONG };
	return { pending, state, thresholds: s.thresholds };
}

function withFacts(state: Record<string, unknown>, facts: string[]): Record<string, unknown> {
	if (!facts.length) return state;
	const had = Array.isArray(state.session_facts) ? (state.session_facts as string[]) : [];
	return { ...state, session_facts: [...had, ...facts] };
}

export interface ReplayOptions {
	runs: number;
	/** Rules and settings are read (never written) under this home's .pi/agent. */
	home: string;
	/** Undefined: dry, the classifier is never called. */
	classify?: (state: Record<string, unknown>, questions: Record<string, unknown>) => Promise<RawClassify>;
}

/** Every candidate of the given session files, replayed: aggregate lines for stdout, and one private JSON row each. */
export async function replay(files: readonly string[], o: ReplayOptions): Promise<{ lines: string[]; rows: string[]; bugs: number; notRebuilt: number }> {
	const read = files.map(readSession);
	const times = read.flatMap((r) => r.times).sort();
	// Every session's answers and candidates in time order: a candidate sees only the answers before it, and at an equal
	// time file order decides, where a candidate comes before its own answer (its classifier call came first).
	type Event = { ts: string; order: number; answer?: Answer; candidate?: Candidate };
	const events: Event[] = [
		...read.flatMap((r, f) => r.answers.map((answer) => ({ ts: answer.ts, order: f * 1e9 + answer.seq, answer }))),
		...read.flatMap((r, f) => r.candidates.map((candidate) => ({ ts: candidate.ts, order: f * 1e9 + candidate.seq, candidate }))),
	];
	events.sort((a, b) => a.ts.localeCompare(b.ts) || a.order - b.order);
	const counts = new Map<string, { allows: number; denies: number }>();
	const key = (root: string, kind: string) => `${root}\0${kind}`;
	const jobs: { c: Candidate; facts: string[] }[] = [];
	for (const ev of events) {
		if (ev.answer) {
			for (const k of ev.answer.kinds) {
				const n = counts.get(key(ev.answer.root, k)) ?? { allows: 0, denies: 0 };
				if (ev.answer.allowed) n.allows++;
				else n.denies++;
				counts.set(key(ev.answer.root, k), n);
			}
		} else if (ev.candidate) {
			const c = ev.candidate;
			const facts = c.kinds.map((kind) => ({ kind, ...(counts.get(key(c.root, kind)) ?? { allows: 0, denies: 0 }) })).filter((h) => h.allows || h.denies).map(historyFact);
			jobs.push({ c, facts });
		}
	}
	const byKind = new Map<string, { allows: number; denies: number }>();
	for (const [k, n] of counts) {
		const kind = k.slice(k.indexOf("\0") + 1);
		const s = byKind.get(kind) ?? { allows: 0, denies: 0 };
		byKind.set(kind, { allows: s.allows + n.allows, denies: s.denies + n.denies });
	}

	const tally = { ok: 0, unstable: 0, bug: 0 };
	let notRebuilt = 0;
	const rows: string[] = [];
	for (const { c, facts } of jobs) {
		const logged: Verdict | undefined = c.log.stage === "jev" ? c.log.guard : undefined;
		const r = rebuild(c, o.home);
		if (!r) notRebuilt++;
		const votes = async (state: Record<string, unknown>): Promise<Vote[]> => {
			if (!o.classify || !r) return [];
			const out: Vote[] = [];
			for (let i = 0; i < o.runs; i++) out.push(voteOf(await o.classify(state, RICH_QUESTIONS), r.pending.envelope, r.thresholds));
			return out;
		};
		const withFact = r ? await votes(withFacts(r.state, facts)) : [];
		const withoutFact = r ? await votes(r.state) : [];
		const status = !o.classify ? "dry" : !r ? "not-rebuilt" : rowVerdict(withFact, withoutFact, logged);
		if (status === "ok" || status === "unstable" || status === "bug") tally[status]++;
		rows.push(JSON.stringify({ ts: c.ts, summary: c.log.summary, logged: logged ?? null, facts: facts.length, withFact, withoutFact, row: status === "bug" ? "BUG" : status }));
	}
	const lines = [
		`window ${times[0] ?? "-"} ${times.at(-1) ?? "-"}`,
		`sessions ${files.length}`,
		`candidates ${jobs.length}`,
		...[...byKind].sort((a, b) => a[0].localeCompare(b[0])).map(([kind, n]) => `history ${kind} allows ${n.allows} denies ${n.denies}`),
		`rows ok ${tally.ok} unstable ${tally.unstable} bug ${tally.bug}`,
		`bugs ${tally.bug}`,
	];
	return { lines, rows, bugs: tally.bug, notRebuilt };
}

async function main(): Promise<number> {
	const args = process.argv.slice(2);
	const take = (name: string): string | undefined => {
		const at = args.indexOf(name);
		return at >= 0 ? args.splice(at, 2)[1] : undefined;
	};
	const dryAt = args.indexOf("--dry");
	const dry = dryAt >= 0;
	if (dry) args.splice(dryAt, 1);
	const runsArg = take("--runs");
	const rowsFile = take("--rows");
	const runs = runsArg === undefined ? 3 : Number(runsArg);
	if (!Number.isInteger(runs) || runs < 1) {
		console.error("--runs takes a whole number of at least 1");
		return 2;
	}
	if (rowsFile !== undefined && privateOutRefused(rowsFile)) {
		console.error("--rows: per-candidate rows go under bench/results/private/ or outside the repository, never elsewhere in it");
		return 2;
	}
	if (!args.length || args.some((a) => a.startsWith("--"))) {
		console.error("usage: bun bench/b28-replay.ts [--dry] [--runs N] [--rows <file>] <session.jsonl | dir>...");
		return 2;
	}
	const out = await replay(sessionFiles(args), { runs, home: os.homedir(), classify: dry ? undefined : await jevRuntime() });
	if (out.notRebuilt) console.error(`${out.notRebuilt} candidate(s) no longer reach the classifier under today's rules and were not run`);
	if (rowsFile !== undefined) {
		fs.mkdirSync(path.dirname(path.resolve(rowsFile)), { recursive: true });
		fs.writeFileSync(rowsFile, out.rows.length ? `${out.rows.join("\n")}\n` : "");
	}
	console.log(out.lines.join("\n"));
	return out.bugs > 0 ? 1 : 0;
}

if (import.meta.main) process.exitCode = await main();
