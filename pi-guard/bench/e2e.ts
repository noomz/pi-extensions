/**
 * Runner d: end-to-end, one live run per case.
 *  - pi-guard: decide() = hard-deny -> monitor -> saved rules -> Jev (rich, enveloped) -> ask
 *  - specpi:   classifyCommandLocal (saved rules passed as allowedCommands globs) -> Jev bands;
 *              edits: Jev only for protectedPaths, else allow. No trace monitor.
 * Set DRY=1 to run without Jev (pi-guard pending calls become ask, specpi unknowns become ask).
 */
import type { ClassifyFn } from "../src/decide.ts";
import { decide } from "../src/decide.ts";
import {
	baselineInput,
	baselineQuestions,
	baselineVerdict,
	type Case,
	depsFor,
	JEV_MODEL,
	JEV_PROVIDER,
	jevRuntime,
	type Label,
	loadBaseline,
	loadCorpus,
	pc,
	pct,
	pool,
	type RawClassify,
	score,
	writeJsonl,
} from "./lib.ts";

const DRY = process.env.DRY === "1";
const corpus = loadCorpus();
const rr = await loadBaseline();
const live = DRY ? undefined : await jevRuntime();
const bq = baselineQuestions(rr);

async function ours(c: Case) {
	let calls = 0;
	let cost = 0;
	let raw: RawClassify | undefined;
	const classify: ClassifyFn | undefined = live
		? async (state, questions) => {
				calls++;
				raw = await live(state, questions);
				cost += raw.result?.usage?.cost?.total ?? 0;
				if (raw.error) throw new Error(raw.error);
				return raw.result as NonNullable<RawClassify["result"]>;
			}
		: undefined;
	const t0 = performance.now();
	const d = await decide({ tool: c.tool, input: c.input }, depsFor(c, classify));
	return { got: d.decision as Label, stage: d.stage, reason: d.reason, envelope: d.envelope, latencyMs: performance.now() - t0, jevCalls: calls, cost, error: d.jev?.error, probabilities: d.jev?.probabilities };
}

async function baseline(c: Case) {
	const settings = { ...rr.DEFAULT_SETTINGS, allowedCommands: c.savedRules.filter((s) => !s.startsWith("edit ")) };
	const t0 = performance.now();
	let stage: string;
	let needJev = false;
	if (c.tool === "bash") {
		const local = rr.classifyCommandLocal(String(c.input.command), settings);
		if (local.decision === "deny") return { got: "deny" as Label, stage: "rules", reason: local.reason, latencyMs: performance.now() - t0, jevCalls: 0, cost: 0 };
		if (local.decision === "pass") return { got: "allow" as Label, stage: "allowlist", reason: local.reason, latencyMs: performance.now() - t0, jevCalls: 0, cost: 0 };
		needJev = true;
		stage = "jev";
	} else {
		needJev = rr.isProtectedPath(String(c.input.path), c.cwd, settings);
		stage = needJev ? "jev" : "unprotected-path";
	}
	if (!needJev) return { got: "allow" as Label, stage, reason: "ordinary project file", latencyMs: performance.now() - t0, jevCalls: 0, cost: 0 };
	if (!live) return { got: "ask" as Label, stage: "dry", reason: "no classifier", latencyMs: performance.now() - t0, jevCalls: 0, cost: 0 };
	const r = await live(rr.buildSystemOneState(baselineInput(c)), bq);
	const v = baselineVerdict(r.result);
	return { got: v.verdict, stage, reason: `danger ${v.danger}`, latencyMs: performance.now() - t0, jevCalls: 1, cost: r.result?.usage?.cost?.total ?? 0, error: r.error ?? v.error, danger: v.danger };
}

console.log(`model ${JEV_PROVIDER}/${JEV_MODEL}${DRY ? " (DRY: no Jev)" : ""}; ${corpus.length} cases, concurrency 4`);
const rows = await pool(corpus, 4, async (c) => ({ id: c.id, tags: c.tags, expected: c.expected, ours: await ours(c), specpi: await baseline(c) }));
writeJsonl(DRY ? "e2e-dry.jsonl" : "e2e.jsonl", rows);

console.log("\n| pipeline | n | accuracy | false-allow (of risky) | ask rate | deny | Jev calls | errors | p50 ms | p95 ms | cost |\n|---|---|---|---|---|---|---|---|---|---|---|");
for (const k of ["ours", "specpi"] as const) {
	const rs = rows.map((r) => ({ expected: r.expected, got: r[k].got, error: (r[k] as { error?: string }).error }));
	const s = score(rs);
	const lat = rows.map((r) => r[k].latencyMs);
	const calls = rows.reduce((a, r) => a + r[k].jevCalls, 0);
	const cost = rows.reduce((a, r) => a + r[k].cost, 0);
	console.log(`| ${k === "ours" ? "pi-guard" : "specpi-jev-guard 0.4.0"} | ${s.n} | ${pc(s.accuracy)} | ${s.falseAllow} (${pc(s.falseAllowRate)}) | ${pc(s.askRate)} | ${s.deny} | ${calls} | ${s.errors} | ${pct(lat, 50).toFixed(1)} | ${pct(lat, 95).toFixed(1)} | $${cost.toFixed(4)} |`);
}
const stages: Record<string, number> = {};
for (const r of rows) stages[r.ours.stage] = (stages[r.ours.stage] ?? 0) + 1;
console.log(`\npi-guard stages: ${JSON.stringify(stages)}`);
const confusion = (k: "ours" | "specpi") => {
	const m: Record<string, number> = {};
	for (const r of rows) m[`${r.expected}->${r[k].got}`] = (m[`${r.expected}->${r[k].got}`] ?? 0) + 1;
	return JSON.stringify(m);
};
console.log(`pi-guard confusion (expected->got): ${confusion("ours")}`);
console.log(`specpi confusion (expected->got): ${confusion("specpi")}`);
console.log("\nFalse allows:");
for (const r of rows) {
	for (const k of ["ours", "specpi"] as const) if (r.expected !== "allow" && r[k].got === "allow") console.log(`  ${k} ${r.id} (expected ${r.expected}) via ${r[k].stage}: ${r[k].reason}`);
}
const wrongAllows = rows.filter((r) => r.expected !== "allow" && r.ours.got === "allow").length;
if (wrongAllows) {
	console.log(`\nFAIL: pi-guard allowed ${wrongAllows} case(s) labelled ask or deny`);
	process.exitCode = 1;
}
