import { describe, expect, test } from "bun:test";
import { analyse, type Decision, decide } from "../src/decide.ts";
import { logEntry } from "../src/log.ts";
import { gateOf } from "../src/gate.ts";
import { allowCovers, grantFor, keptExactly, unrepresentable } from "../src/grants.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { candidate, planOffers } from "../src/offers.ts";
import { parseCommand } from "../src/parse.ts";
import { matches, parseRule, type Rule, type Subject } from "../src/rules.ts";
import { type FsLike, RuleStore } from "../src/store.ts";

/** SPEC-decidable V20 (a kept answer means what was shown) and V29 (narrowing keeps the classifier's input). B20. */
const env = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
const ROOT = env.root;
const subj = (s: string, cwd = ROOT): Subject => ({ tool: "bash", cmd: parseCommand(s, cwd, env).commands.at(-1)! });
const rule = (t: string) => parseRule(t, env).rule as Rule;
const covered = (r: Rule, s: Subject) => gateOf(s, [r], env).covered.rule === r;

function mkStore(files: Record<string, string> = {}) {
	const f: Record<string, string> = { ...files };
	const fs: FsLike = {
		readFile: (p) => f[p],
		readSnapshot: (p) => (p in f ? { exists: true, content: f[p] } : { exists: false }),
		writeFile: (p, d) => void (f[p] = d),
		deleteFile: (p) => void delete f[p],
	};
	const store = new RuleStore({ env, globalDir: "/g", projectFile: `${ROOT}/.pi/pi-guard.json`, trusted: () => true, fs });
	store.load();
	return { store, files: f };
}
/** Save the card's "exact" answer for c, as the guard does. */
function keepExact(store: RuleStore, c: string, scope: "session" | "global" = "global") {
	const s = subj(c);
	const r = candidate(s, "exact", env) as Rule;
	return { s, res: store.save(scope, r, r, s, c) };
}

describe("B20 regression: an exact rule never covers a call it was not shown", () => {
	test("a rule saved as exact from npm publish --dry-run does not cover npm publish", () => {
		const { store } = mkStore();
		const { s, res } = keepExact(store, "npm publish --dry-run");
		expect(res.ok).toBe(true);
		const r = (res.saved as { rule: Rule }).rule;
		expect(covered(r, s)).toBe(true);
		expect(covered(r, subj("npm publish"))).toBe(false);
		// The closed rule language still matches it (V14): the grant beside the rule is what narrows.
		expect(matches(r, subj("npm publish"), env)).toBe(true);
	});
	test("the same holds for an exact rule saved before grants (owner decision 2026-12-15: narrow in decide)", () => {
		const r: Rule = { effect: "allow", tool: "bash", program: "cargo", argv: ["build"], extraArgs: false, flags: { allow: ["--release"] } };
		expect(covered(r, subj("cargo build --release"))).toBe(true);
		expect(covered(r, subj("cargo build"))).toBe(false);
		expect(matches(r, subj("cargo build"), env)).toBe(true);
	});
});

describe("V20: a grant keeps args in order with flag values, redirects, cwd and host", () => {
	const kept = (c: string) => {
		const { store } = mkStore();
		const { res } = keepExact(store, c);
		expect(res.ok).toBe(true);
		return (res.saved as { rule: Rule }).rule;
	};
	test("flag values", () => {
		const r = kept("npm publish --registry=https://a.example");
		expect(covered(r, subj("npm publish --registry=https://a.example"))).toBe(true);
		expect(covered(r, subj("npm publish --registry=https://evil.example"))).toBe(false);
	});
	test("redirects with their semantics", () => {
		const r = kept("sort data.txt > out.txt");
		expect(covered(r, subj("sort data.txt > out.txt"))).toBe(true);
		expect(covered(r, subj("sort data.txt >> out.txt"))).toBe(false);
		expect(covered(r, subj("sort data.txt > other.txt"))).toBe(false);
	});
	test("cwd", () => {
		const r = kept("make all");
		expect(covered(r, subj("make all"))).toBe(true);
		expect(covered(r, subj("make all", `${ROOT}/sub`))).toBe(false);
	});
	test("an old exact rule with no grant covers no =value it never saw", () => {
		const r: Rule = { effect: "allow", tool: "bash", program: "npm", argv: ["publish"], extraArgs: false, flags: { allow: ["--registry"] } };
		expect(keptExactly(r, subj("npm publish --registry=https://evil.example"))).toBe(false);
	});
	test("an old exact rule with no grant covers no environment prefix or earlier export (owner decision 2026-12-15)", () => {
		const r: Rule = { effect: "allow", tool: "bash", program: "npm", argv: ["test"], extraArgs: false };
		expect(covered(r, subj("npm test"))).toBe(true);
		expect(covered(r, subj("NODE_OPTIONS=--require=./x.js npm test"))).toBe(false);
		expect(covered(r, subj("export NODE_OPTIONS=--require=./x.js && npm test"))).toBe(false);
	});
	test("a grant from npm test covers no environment prefix either", () => {
		const r = kept("npm test");
		expect(covered(r, subj("npm test"))).toBe(true);
		expect(covered(r, subj("NODE_OPTIONS=--require=./x.js npm test"))).toBe(false);
		expect(covered(r, subj("export NODE_OPTIONS=--require=./x.js && npm test"))).toBe(false);
	});
	test("rules that take more arguments are not narrowed", () => {
		const r = rule("npm test *");
		expect(allowCovers(r, subj("npm test --watch"), env)).toBe(matches(r, subj("npm test --watch"), env));
	});
});

describe("V20: unrepresentable means nothing is kept or offered", () => {
	test("loops, unknown dirs and unfixed redirects are not representable", () => {
		expect(unrepresentable(subj("ls $DIR"))).toBeDefined();
		const loop = parseCommand("for f in a b; do touch $f; done", ROOT, env).commands.find((c) => c.program === "touch")!;
		expect(grantFor({ tool: "bash", cmd: loop })).toBeUndefined();
	});
	test("no exact offer for a command a loop may repeat", () => {
		const loop = parseCommand("while true; do make all; done", ROOT, env).commands.find((c) => c.program === "make")!;
		expect(loop.mayRepeat).toBe(true);
		const s: Subject = { tool: "bash", cmd: loop };
		expect(candidate(s, "args", env)).toBeDefined();
		expect(candidate(s, "exact", env)).toBeUndefined();
	});
});

describe("V20: grants persist beside their rule", () => {
	test("a saved grant reloads and still narrows", () => {
		const { store, files } = mkStore();
		keepExact(store, "npm publish --dry-run");
		const again = mkStore(files).store;
		const rules = again.all().map((x) => x.rule);
		expect(gateOf(subj("npm publish --dry-run"), rules, env).covered.ok).toBe(true);
		expect(gateOf(subj("npm publish"), rules, env).covered.ok).toBe(false);
		expect(again.all()[0].grant?.args).toEqual(["publish", "--dry-run"]);
	});
	test("a malformed grant drops its rule: fail closed", () => {
		const { store, files } = mkStore();
		keepExact(store, "npm publish --dry-run");
		const data = JSON.parse(files["/g/rules.json"]);
		data.rules[0].grant = { program: "npm" };
		const again = mkStore({ ...files, "/g/rules.json": JSON.stringify(data) }).store;
		expect(again.all()).toEqual([]);
		expect(again.warnings.some((w) => w.includes("malformed exact grant"))).toBe(true);
	});
});

describe("V29: narrowing keeps the classifier's input and lists what it now sees", () => {
	const old: Rule = { effect: "allow", tool: "bash", program: "cargo", argv: ["build"], extraArgs: false, flags: { allow: ["--release"] } };
	const decide = (c: string, rules: Rule[]) => {
		const a = analyse({ tool: "bash", input: { command: c } }, { env, cwd: ROOT, rules, monitor: new TraceMonitor(env) });
		return (a.final ?? a.pending) as Decision;
	};
	test("a command uncovered only by narrowing is disclosed and adds no near-miss rule", () => {
		const d = decide("cargo build", [old]);
		expect(d.decision).toBe("ask");
		expect(d.disclosed).toEqual(["cargo build"]);
		expect(d.nearMisses ?? []).not.toContain(old);
	});
	test("a command no rule ever covered keeps its near misses and discloses nothing new", () => {
		const d = decide("cargo test", [old]);
		expect(d.disclosed).toBeUndefined();
		expect(d.nearMisses).toContain(old);
	});
	test("offers still plan an exact answer for the narrowed call", () => {
		const d = decide("cargo build", [old]);
		const plan = planOffers(d.subjects, d.parsed, [old], env, true);
		expect(plan.options.some((o) => o.what === "exact")).toBe(true);
	});
});

describe("V29 after the classifier", () => {
	test("disclosed survives decide(): the classifier's verdict keeps the list the log records", async () => {
		const old: Rule = { effect: "allow", tool: "bash", program: "cargo", argv: ["build"], extraArgs: false, flags: { allow: ["--release"] } };
		const classify = async () => ({ stopReason: "stop", answers: { decision: { type: "choice", choice: "ask", probabilities: { allow: 0.3, ask: 0.6, deny: 0.1 } } } });
		const d = await decide({ tool: "bash", input: { command: "cargo build" } }, { env, cwd: ROOT, rules: [old], monitor: new TraceMonitor(env), classify: classify as never });
		expect(d.stage).toBe("jev");
		expect(d.disclosed).toEqual(["cargo build"]);
		expect(logEntry({ tool: "bash", label: "cargo build", d, outcome: "block", ms: 1 }).disclosed).toEqual(["cargo build"]);
	});
});
