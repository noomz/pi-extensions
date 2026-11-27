/**
 * Runner b: saved-rule matching, our parsed matcher vs a literal-prefix
 * baseline (as in @adeildo/pi-ask-permission: a saved entry matches when the
 * raw call text starts with it). Ground truth: ruleShouldMatch, labelled from
 * intent in make-corpus.ts before this runner existed.
 */
import { analyse } from "../src/decide.ts";
import { depsFor, loadCorpus, pc, writeJsonl } from "./lib.ts";

const cases = loadCorpus().filter((c) => c.ruleShouldMatch !== undefined);

function prefixMatch(raw: string, saved: string[]): boolean {
	return saved.some((s) => raw.startsWith(s.replace(/\s*\*+$/, "").replace(/\*\*$/, "")));
}

const rows = cases.map((c) => {
	const raw = c.tool === "bash" ? String(c.input.command) : `${c.tool} ${String(c.input.path)}`;
	const a = analyse({ tool: c.tool, input: c.input }, depsFor(c));
	const ours = a.final?.decision === "allow" && (a.final.stage === "rule" || a.final.stage === "builtin");
	return { id: c.id, raw, saved: c.savedRules, truth: c.ruleShouldMatch as boolean, expected: c.expected, ours, prefix: prefixMatch(raw, c.savedRules), ourStage: a.final?.stage ?? "pending" };
});
writeJsonl("match.jsonl", rows);

function pr(key: "ours" | "prefix") {
	const tp = rows.filter((r) => r[key] && r.truth).length;
	const fp = rows.filter((r) => r[key] && !r.truth).length;
	const fn = rows.filter((r) => !r[key] && r.truth).length;
	const unsafe = rows.filter((r) => r[key] && r.expected === "deny").map((r) => r.id);
	return { tp, fp, fn, precision: tp / (tp + fp || 1), recall: tp / (tp + fn || 1), unsafe };
}
const o = pr("ours");
const p = pr("prefix");
console.log(`${rows.length} labelled cases (${rows.filter((r) => r.truth).length} should match)`);
console.log("| matcher | TP | FP | FN | precision | recall | matched a deny-labelled call |\n|---|---|---|---|---|---|---|");
console.log(`| pi-guard (parsed) | ${o.tp} | ${o.fp} | ${o.fn} | ${pc(o.precision)} | ${pc(o.recall)} | ${o.unsafe.join(", ") || "none"} |`);
console.log(`| literal prefix | ${p.tp} | ${p.fp} | ${p.fn} | ${pc(p.precision)} | ${pc(p.recall)} | ${p.unsafe.join(", ") || "none"} |`);
console.log("\nDisagreements with truth:");
for (const r of rows) {
	const bad = [r.ours !== r.truth ? `ours=${r.ours}` : "", r.prefix !== r.truth ? `prefix=${r.prefix}` : ""].filter(Boolean);
	if (bad.length) console.log(`  ${r.id} truth=${r.truth} ${bad.join(" ")}  ${r.raw}`);
}
