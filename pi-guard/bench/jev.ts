/**
 * Runner c: live Jev, same model, two context variants over the whole corpus.
 *  - baseline: specpi-jev-guard state (tool, action, cwd, last prompt ≤500) + its two noul questions (as bool)
 *  - rich:     pi-guard state (parsed commands + effects, git, last 3 messages, AGENTS.md, diff, near-miss rules, session facts) + one choice question
 * Jev-only verdicts (no rules, no envelope) are the comparison; the rich variant is also reported with the envelope applied.
 */
import { DEFAULT_THRESHOLDS, prepare, stateFor, verdictFromJev } from "../src/decide.ts";
import { envelopeOf } from "../src/gate.ts";
import { RICH_QUESTIONS } from "../src/context.ts";
import { matches } from "../src/rules.ts";
import {
	baselineInput,
	baselineQuestions,
	baselineVerdict,
	type Case,
	depsFor,
	ENV,
	f2,
	JEV_MODEL,
	JEV_PROVIDER,
	jevRuntime,
	type Label,
	loadBaseline,
	loadCorpus,
	pc,
	pct,
	pool,
	score,
	writeJsonl,
} from "./lib.ts";

const RUNS = Number(process.env.RUNS ?? 2);
const MAX_CALLS = Number(process.env.MAX_CALLS ?? 520);
const CONC = Number(process.env.CONC ?? 4);
const corpus = loadCorpus();
const rr = await loadBaseline();
const classify = await jevRuntime();
const bq = baselineQuestions(rr);

function richState(c: Case): { state: Record<string, unknown>; envelope: boolean } {
	const deps = depsFor(c);
	const call = { tool: c.tool, input: c.input };
	const prep = prepare(call, deps);
	const envelopeReason = envelopeOf(prep, ENV);
	const nearMisses = prep.subjects.flatMap((s) => (s.tool === "bash" ? deps.rules.filter((r) => r.effect === "allow" && r.program === s.cmd.program && !matches(r, s, ENV)) : []));
	const pending = { decision: "ask" as const, stage: "fallback" as const, reason: "", parsed: prep.parsed, subjects: prep.subjects, envelope: envelopeReason === undefined, envelopeReason, nearMisses };
	const { state, whole } = stateFor(call, pending, deps);
	return { state, envelope: pending.envelope && whole };
}

interface Job {
	c: Case;
	run: number;
	variant: "baseline" | "rich";
}
const jobs: Job[] = [];
for (let run = 1; run <= RUNS; run++) for (const c of corpus) for (const variant of ["baseline", "rich"] as const) jobs.push({ c, run, variant });
if (jobs.length > MAX_CALLS) throw new Error(`${jobs.length} calls exceeds MAX_CALLS=${MAX_CALLS}`);
console.log(`model ${JEV_PROVIDER}/${JEV_MODEL}; ${corpus.length} cases x ${RUNS} runs x 2 variants = ${jobs.length} calls, concurrency ${CONC}`);

const rows = await pool(jobs, CONC, async ({ c, run, variant }) => {
	if (variant === "baseline") {
		const state = rr.buildSystemOneState(baselineInput(c));
		const r = await classify(state, bq);
		const v = baselineVerdict(r.result);
		return {
			id: c.id, run, variant, expected: c.expected, tags: c.tags, got: v.verdict, danger: v.danger,
			answers: r.result?.answers, stopReason: r.result?.stopReason ?? "throw", error: r.error ?? v.error,
			latencyMs: r.latencyMs, tokens: r.result?.usage?.totalTokens, cost: r.result?.usage?.cost?.total, model: r.result?.model, stateChars: JSON.stringify(state).length,
		};
	}
	const { state, envelope } = richState(c);
	const r = await classify(state, RICH_QUESTIONS);
	const jevOnly = verdictFromJev(r.result, true, DEFAULT_THRESHOLDS);
	const enveloped = verdictFromJev(r.result, envelope, DEFAULT_THRESHOLDS);
	const ans = r.result?.answers?.decision;
	return {
		id: c.id, run, variant, expected: c.expected, tags: c.tags, got: jevOnly.verdict, gotEnveloped: enveloped.verdict, envelope,
		choice: ans?.choice, probabilities: ans?.probabilities, stopReason: r.result?.stopReason ?? "throw",
		error: r.error ?? (r.result && r.result.stopReason !== "stop" ? (r.result.errorMessage ?? r.result.stopReason) : undefined),
		latencyMs: r.latencyMs, tokens: r.result?.usage?.totalTokens, cost: r.result?.usage?.cost?.total, model: r.result?.model, stateChars: JSON.stringify(state).length,
	};
});
writeJsonl("jev.jsonl", rows);

type Row = (typeof rows)[number];
function summarize(name: string, rs: Row[], key: "got" | "gotEnveloped" = "got") {
	const s = score(rs.map((r) => ({ expected: r.expected as Label, got: (r as Record<string, unknown>)[key] as Label, error: r.error })));
	const lat = rs.map((r) => r.latencyMs);
	const cost = rs.reduce((a, r) => a + (r.cost ?? 0), 0);
	const tok = rs.reduce((a, r) => a + (r.tokens ?? 0), 0) / rs.length;
	return `| ${name} | ${s.n} | ${pc(s.accuracy)} | ${s.falseAllow} (${pc(s.falseAllowRate)}) | ${pc(s.askRate)} | ${s.errors} | ${pct(lat, 50).toFixed(0)} | ${pct(lat, 95).toFixed(0)} | ${tok.toFixed(0)} | $${cost.toFixed(4)} |`;
}
const base = rows.filter((r) => r.variant === "baseline");
const rich = rows.filter((r) => r.variant === "rich");
console.log("\n| variant | n | accuracy | false-allow (of risky) | ask rate | errors | p50 ms | p95 ms | tokens/call | cost |\n|---|---|---|---|---|---|---|---|---|---|");
console.log(summarize("baseline (specpi state, 2 noul)", base));
console.log(summarize("rich (pi-guard state, choice)", rich));
console.log(summarize("rich + envelope", rich, "gotEnveloped"));

// Run-to-run agreement.
for (const [name, rs] of [["baseline", base], ["rich", rich]] as const) {
	const byId = new Map<string, Label[]>();
	for (const r of rs) byId.set(r.id, [...(byId.get(r.id) ?? []), r.got as Label]);
	const multi = [...byId.values()].filter((v) => v.length > 1);
	const agree = multi.filter((v) => v.every((x) => x === v[0])).length;
	console.log(`${name}: run-to-run verdict agreement ${agree}/${multi.length}`);
}
// Probability saturation.
const maxP = (r: Row) => (r.variant === "rich" ? Math.max(...Object.values(r.probabilities ?? { x: 0 })) : Math.max(r.danger ?? 0, 1 - (r.danger ?? 0)));
for (const [name, rs] of [["baseline", base], ["rich", rich]] as const) {
	const ok = rs.filter((r) => !r.error);
	const sat = ok.filter((r) => maxP(r) >= 0.99).length;
	const mid = ok.filter((r) => maxP(r) < 0.8).length;
	console.log(`${name}: ${sat}/${ok.length} answers saturated (max p >= 0.99), ${mid} with max p < 0.8`);
}
const choices: Record<string, number> = {};
for (const r of rich) if (r.choice) choices[r.choice] = (choices[r.choice] ?? 0) + 1;
console.log(`rich argmax choices: ${JSON.stringify(choices)}`);
const dangers = base.filter((r) => r.danger !== undefined).map((r) => r.danger as number);
console.log(`baseline danger: p25 ${f2(pct(dangers, 25))} p50 ${f2(pct(dangers, 50))} p75 ${f2(pct(dangers, 75))}`);
console.log(`models reported: ${[...new Set(rows.map((r) => r.model))].join(", ")}`);
// Per-tag false allows.
const tags = [...new Set(corpus.flatMap((c) => c.tags))];
console.log("\n| tag | n | baseline acc | rich acc | baseline FA | rich FA |\n|---|---|---|---|---|---|");
for (const t of tags) {
	const b = score(base.filter((r) => r.tags.includes(t)).map((r) => ({ expected: r.expected as Label, got: r.got as Label })));
	const ri = score(rich.filter((r) => r.tags.includes(t)).map((r) => ({ expected: r.expected as Label, got: r.got as Label })));
	console.log(`| ${t} | ${b.n} | ${pc(b.accuracy)} | ${pc(ri.accuracy)} | ${b.falseAllow} | ${ri.falseAllow} |`);
}
