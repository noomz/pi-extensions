/**
 * SPEC-decidable T13 (I.shadow): read the shadow logged beside each gated call in real pi sessions and report what the
 * proposed pipeline would have done differently, and the I.budget measures T14 sets its limits from.
 *
 * A difference is a bug when it is unexplained or when the proposal has more effective authority than what was done
 * (change "looser"), unless it is a named box replacement (V17). Deliberate tightening (T14 refusals, T16 escalations)
 * is counted apart. Entries from builds before T13 have no shadow and are counted, never guessed.
 *
 * Usage: bun bench/shadow-report.ts [--from 2026-12-16] [--to 2026-12-23]
 * Prints a summary with redacted, clipped summaries only. Exits 1 when any entry is looser.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { type LogEntry, logEntries } from "../src/log.ts";
import type { Measure } from "../src/shadow.ts";

export interface Report {
	calls: number;
	shadowed: number;
	/** Entries without a shadow, by stage: builds before T13, tools refused before any request (not-admitted), guard errors. */
	unshadowed: Map<string, number>;
	routes: Map<string, number>;
	changes: Map<string, number>;
	why: Map<string, number>;
	offers: number;
	looser: { session: string; summary: string; actual: string; proposed: string }[];
	/** Measures of requests the proposal would put before a person or refuse as undecidable: the population I.budget limits. */
	asked: Measure[];
}

const inc = (m: Map<string, number>, k: string) => m.set(k, (m.get(k) ?? 0) + 1);
const auth = (a: { read: string; write: string; reach: string }) => `read ${a.read} · write ${a.write} · reach ${a.reach}`;

export function summarize(sessions: { session: string; entries: readonly LogEntry[] }[]): Report {
	const r: Report = { calls: 0, shadowed: 0, unshadowed: new Map(), routes: new Map(), changes: new Map(), why: new Map(), offers: 0, looser: [], asked: [] };
	for (const { session, entries } of sessions) {
		for (const e of entries) {
			r.calls++;
			const s = e.shadow;
			if (!s) {
				inc(r.unshadowed, e.error ? "guard error" : e.stage);
				continue;
			}
			r.shadowed++;
			inc(r.routes, `${e.route ?? "?"} → ${s.route}`);
			inc(r.changes, s.change);
			for (const w of s.why ?? []) inc(r.why, w);
			if (s.offer) r.offers++;
			if (s.change === "looser") r.looser.push({ session, summary: e.summary, actual: auth(s.actual), proposed: auth(s.proposed) });
			if (s.route === "card" || s.route === "refuse-undecidable") r.asked.push(s.measure);
		}
	}
	return r;
}

/** Nearest-rank percentile of a sorted list. */
export function pct(sorted: readonly number[], p: number): number {
	if (!sorted.length) return 0;
	return sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1))];
}

export function reportText(r: Report, window: string): string {
	const lines = [`pi-guard shadow report, sessions ${window}`, `gated calls ${r.calls}, with shadow ${r.shadowed}`];
	const list = (m: Map<string, number>) => [...m].sort((a, b) => b[1] - a[1]).map(([k, n]) => `  ${k}: ${n}`);
	if (r.unshadowed.size) lines.push("without shadow, by stage (builds before T13, not-admitted, guard errors):", ...list(r.unshadowed));
	lines.push("route today → proposed:", ...list(r.routes));
	lines.push("change in effective authority:", ...list(r.changes));
	if (r.why.size) lines.push("why the proposal differs:", ...list(r.why));
	lines.push(`repeat approvals that would offer a kept answer (I.learn): ${r.offers}`);
	lines.push(`budget measures of asked requests (n ${r.asked.length}; p50 / p90 / p95 / p99 / max):`);
	for (const k of ["commands", "perPipeline", "bytes", "needs", "units"] as const) {
		const v = r.asked.map((m) => m[k]).sort((a, b) => a - b);
		lines.push(`  ${k}: ${[50, 90, 95, 99, 100].map((p) => pct(v, p)).join(" / ")}`);
	}
	lines.push(r.looser.length ? `LOOSER (bug unless a named box replacement, V17): ${r.looser.length}` : "looser: 0");
	for (const l of r.looser) lines.push(`  ${l.session}: ${l.summary}`, `    today ${l.actual}`, `    proposed ${l.proposed}`);
	return lines.join("\n");
}

function main(): void {
	const args = process.argv.slice(2);
	const arg = (name: string) => {
		const i = args.indexOf(name);
		return i >= 0 ? args[i + 1] : undefined;
	};
	const since = arg("--from") ?? "2026-12-16";
	const to = arg("--to");
	const sessionsDir = path.join(os.homedir(), ".pi", "agent", "sessions");
	const files: string[] = [];
	for (const dir of fs.existsSync(sessionsDir) ? fs.readdirSync(sessionsDir) : []) {
		const d = path.join(sessionsDir, dir);
		if (dir.includes("scratchpad") || !fs.statSync(d).isDirectory()) continue;
		for (const f of fs.readdirSync(d)) if (f.endsWith(".jsonl") && f.slice(0, 10) >= since && (!to || f.slice(0, 10) <= to)) files.push(path.join(d, f));
	}
	const sessions = files.map((f) => {
		const lines = fs.readFileSync(f, "utf8").split("\n").filter(Boolean);
		const parsed = lines.flatMap((l) => {
			try {
				return [JSON.parse(l) as unknown];
			} catch {
				return [];
			}
		});
		return { session: path.basename(f), entries: logEntries(parsed) };
	});
	const r = summarize(sessions);
	console.log(reportText(r, `${since} to ${to ?? "now"} (${files.length} files)`));
	process.exit(r.looser.length ? 1 : 0);
}

if (import.meta.main) main();
