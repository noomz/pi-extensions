/** Runner a: deterministic per-stage latency (no network). */
import { analyse } from "../src/decide.ts";
import { parseCommand } from "../src/parse.ts";
import { contains, matches, parseRule, type Rule, type Subject } from "../src/rules.ts";
import { depsFor, ENV, HOME, loadCorpus, pct, ROOT, writeJsonl } from "./lib.ts";

const ITER = Number(process.env.ITER ?? 200);
const corpus = loadCorpus();
const bashCases = corpus.filter((c) => c.tool === "bash");
const ruleTexts = ["pnpm test", "pnpm test *", "git status *", "git *", "git log *", "npm run build", "rm *", "ls *", "edit src/**", "deny git push", "cargo test *", "make *"];
const rules: Rule[] = ruleTexts.map((t) => parseRule(t, ENV, { pathGlob: `${ROOT}/**` }).rule as Rule);
const subjects: Subject[] = bashCases.flatMap((c) => parseCommand(String(c.input.command), c.cwd, HOME).commands.map((cmd) => ({ tool: "bash" as const, cmd })));

const samples: Record<string, number[]> = { parse: [], match: [], contains: [], pipeline: [], baseline_local: [] };
const time = (k: string, fn: () => void) => {
	const t0 = performance.now();
	fn();
	samples[k].push((performance.now() - t0) * 1000);
};

const rr = await import(`${process.env.HOME}/.pi/agent/npm/node_modules/specpi-jev-guard/extensions/risk-rules.ts`);

// Warm up WASM and JIT.
for (let i = 0; i < 20; i++) for (const c of bashCases) parseCommand(String(c.input.command), c.cwd, HOME);

for (let it = 0; it < ITER; it++) {
	for (const c of bashCases) time("parse", () => parseCommand(String(c.input.command), c.cwd, HOME));
	for (const s of subjects) time("match", () => rules.forEach((r) => matches(r, s, ENV)));
	time("contains", () => rules.forEach((a) => rules.forEach((b) => contains(a, b))));
	for (const c of corpus) {
		const deps = depsFor(c);
		time("pipeline", () => analyse({ tool: c.tool, input: c.input }, deps));
	}
	for (const c of bashCases) time("baseline_local", () => rr.classifyCommandLocal(String(c.input.command), rr.DEFAULT_SETTINGS));
}

const units: Record<string, string> = {
	parse: "one bash command",
	match: `one simple command vs ${rules.length} rules`,
	contains: `${rules.length}x${rules.length} = ${rules.length ** 2} rule pairs`,
	pipeline: "analyse() one case, no Jev (deps built outside the timer)",
	baseline_local: "specpi classifyCommandLocal one command",
};
const rows = Object.entries(samples).map(([stage, xs]) => ({ stage, unit: units[stage], n: xs.length, p50_us: +pct(xs, 50).toFixed(1), p95_us: +pct(xs, 95).toFixed(1), max_us: +Math.max(...xs).toFixed(1) }));
writeJsonl("latency.jsonl", rows);
console.log(`| stage | unit | n | p50 µs | p95 µs |\n|---|---|---|---|---|`);
for (const r of rows) console.log(`| ${r.stage} | ${r.unit} | ${r.n} | ${r.p50_us} | ${r.p95_us} |`);
