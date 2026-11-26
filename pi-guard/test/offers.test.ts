import { describe, expect, test } from "bun:test";
import { analyse } from "../src/decide.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { askSample, env as uiEnv } from "../bench/ui-samples.ts";
import { coversText, defaultWhat, examples, planOffers } from "../src/offers.ts";
import { parseCommand } from "../src/parse.ts";
import { describe as describeRule, describeHuman, matches, parseRule, type Rule, ruleLabel, type Subject } from "../src/rules.ts";
import { type FsLike, RuleStore } from "../src/store.ts";

const env = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
const ROOT = env.root;

function plan(cmd: string, rules: Rule[] = [], trusted = true, cwd = ROOT) {
	const parsed = parseCommand(cmd, cwd, env);
	const subjects: Subject[] = parsed.commands.map((c) => ({ tool: "bash", cmd: c }));
	return { p: planOffers(subjects, parsed, rules, env, trusted), subjects };
}

describe("offers never include a rule that misses the approved call", () => {
	test("every offered rule covers its subject, for many calls", () => {
		for (const cmd of ["pnpm test", "pnpm test --filter web", "git push origin feat", "git push --force origin feat", "npm run build -- --prod", "cd ~/proj && pnpm test", "chmod -R u+w build", "find . -name x -delete"]) {
			const { p } = plan(cmd);
			for (const o of p.options) {
				const covers = p.uncovered.every((s) => o.rules.some((r) => matches(r, s, env)));
				const noStray = o.rules.every((r) => p.uncovered.some((s) => matches(r, s, env)));
				expect([cmd, o.where, o.what, covers, noStray]).toEqual([cmd, o.where, o.what, true, true]);
			}
		}
	});
	test("rm -rf dist offers only Allow once, with a reason", () => {
		const { p } = plan("rm -rf dist");
		expect(p.options).toEqual([]);
		expect(p.reason).toContain("delete");
	});
	test("git push --force: the any-args rule (which would exclude --force) is not offered", () => {
		const { p } = plan("git push --force origin feat");
		expect(p.options.some((o) => o.what === "args")).toBe(false);
		expect(p.options.some((o) => o.what === "exact")).toBe(true);
	});
	test("project scope hidden when untrusted", () => {
		const { p } = plan("pnpm test", [], false);
		expect(p.options.some((o) => o.where === "project")).toBe(false);
		expect(p.options.some((o) => o.where === "session")).toBe(true);
	});
	test("dynamic commands cannot be remembered", () => {
		const { p } = plan("cat $F > out.txt");
		expect(p.options).toEqual([]);
		expect(p.reason).toBeDefined();
	});
	test("default WHAT: exact for a bare call, any args otherwise", () => {
		expect(defaultWhat(plan("pnpm test").p, "project")).toBe("exact");
		expect(defaultWhat(plan("pnpm test --filter web").p, "project")).toBe("args");
	});
});

describe("cd never gets a rule", () => {
	test("cd outside the project is not an uncovered subject", () => {
		const { p } = plan("cd /tmp/x && pnpm test");
		expect(p.uncovered.map((s) => (s as { cmd: { program: string } }).cmd.program)).toEqual(["pnpm"]);
	});
	test("analyse: cd + covered command is allowed by the rule alone", () => {
		const rule = parseRule("pnpm test", env, { pathGlob: `${ROOT}/**` }).rule as Rule;
		const a = analyse({ tool: "bash", input: { command: "cd /home/dev/proj/web && pnpm test" } }, { env, cwd: ROOT, rules: [rule], monitor: new TraceMonitor(env) });
		expect(a.final?.decision).toBe("allow");
		expect(a.final?.matched).toEqual([rule]);
	});
	test("analyse: cd outside the project still asks for the moved command", () => {
		const rule = parseRule("pnpm test", env, { pathGlob: `${ROOT}/**` }).rule as Rule;
		const a = analyse({ tool: "bash", input: { command: "cd /tmp && pnpm test" } }, { env, cwd: ROOT, rules: [rule], monitor: new TraceMonitor(env) });
		expect(a.pending?.decision).toBe("ask");
	});
});

describe("human labels", () => {
	test("project glob as ./**, home as ~, force deny-list summarised", () => {
		const push = plan("git push origin feat").p.options.find((o) => o.where === "project" && o.what === "args")?.rules[0] as Rule;
		expect(describeHuman(push, env)).toBe("git push … (no force) +network in ./**");
		expect(describeHuman({ effect: "allow", tool: "bash", program: "ls", argv: [], extraArgs: true, pathGlob: "/home/dev/other/**" }, env)).toBe("ls … in ~/other/**");
		expect(describeHuman({ effect: "deny", tool: "bash", program: "rm", argv: [], extraArgs: true }, env)).toBe("deny rm … anywhere");
		// A bash deny rule applies in every directory, whatever pathGlob it carries.
		const scopedDeny: Rule = { effect: "deny", tool: "bash", program: "rm", argv: [], extraArgs: true, pathGlob: `${env.root}/**` };
		expect(describeHuman(scopedDeny, env)).toBe("deny rm … anywhere");
		expect(describeRule(scopedDeny)).toBe("deny rm [any args] anywhere");
		expect(describeRule({ effect: "deny", tool: "edit", pathGlob: `${env.root}/**` })).toBe(`deny edit ${env.root}/**`);
		expect(ruleLabel({ effect: "allow", tool: "edit", pathGlob: `${ROOT}/src/**` }, env)).toBe("edit ./src/**");
		expect(ruleLabel({ effect: "allow", tool: "bash", program: "pnpm", argv: ["test"], extraArgs: false }, env)).toBe("pnpm test");
		const label = describeHuman(push, env);
		expect(label).not.toContain("not{");
		expect(label).not.toContain(ROOT);
	});
});

describe("remember examples", () => {
	test("exact rule covers the call and its cd form, still asks for added flags and chains", () => {
		const r = plan("pnpm test").p.options.find((o) => o.where === "project" && o.what === "exact")?.rules as Rule[];
		const ex = examples("pnpm test", r, ROOT, env);
		expect(ex.covers).toEqual(["pnpm test", "cd ~/proj && pnpm test"]);
		expect(ex.asks).toEqual(["pnpm test --update", "pnpm test; rm -rf src"]);
	});
	test("any-args rule moves the added-flag variant to covers", () => {
		const r = plan("pnpm test").p.options.find((o) => o.where === "project" && o.what === "args")?.rules as Rule[];
		expect(examples("pnpm test", r, ROOT, env).covers).toContain("pnpm test --update");
	});
});

describe("store: hits, edit, move, delete, config file", () => {
	function memFs(init: Record<string, string> = {}): FsLike & { files: Record<string, string> } {
		const files = { ...init };
		return { files, readFile: (p) => files[p], writeFile: (p, d) => void (files[p] = d) };
	}
	const mk = (files: Record<string, string> = {}) => {
		const fs = memFs(files);
		const store = new RuleStore({ env, globalDir: "/g", projectFile: `${ROOT}/.pi/pi-guard.json`, trusted: () => true, fs, configFile: "/home/dev/.pi/agent/pi-guard.json" });
		store.load();
		return { store, fs };
	};
	test("hits and lastUsed persist", () => {
		const { store, fs } = mk({ "/g/rules.json": JSON.stringify({ rules: ["pnpm test"] }) });
		store.recordHits([store.global[0].rule], new Date("2026-11-18T00:00:00Z"));
		expect(JSON.parse(fs.files["/g/rules.json"]).rules[0]).toMatchObject({ hits: 1, lastUsed: "2026-11-18T00:00:00.000Z" });
		const { store: again } = mk(fs.files);
		expect(again.global[0].hits).toBe(1);
	});
	test("move to project confines the path; delete removes", () => {
		const { store } = mk({ "/g/rules.json": JSON.stringify({ rules: ["pnpm lint *"] }) });
		expect(store.replace(store.global[0], store.global[0].rule, "project").ok).toBe(true);
		expect(store.project[0].rule.pathGlob).toBe(`${ROOT}/**`);
		expect(store.remove(store.project[0]).ok).toBe(true);
		expect(store.all().length).toBe(0);
	});
	test("config file is lenient and read-only from the manager", () => {
		const { store } = mk({ "/home/dev/.pi/agent/pi-guard.json": JSON.stringify({ rules: ["npm run *", "dd *"], colour: "x", thresholds: { allowMin: 2 } }) });
		expect(store.config.map((r) => r.rule.program)).toEqual(["npm"]);
		const w = store.warnings.join("\n");
		expect(w).toContain('unknown key "colour"');
		expect(w).toContain("rejected");
		expect(w).toContain("thresholds.allowMin");
		expect(store.remove(store.config[0]).ok).toBe(false);
	});
	test("broken config gives a warning, not a crash", () => {
		const { store } = mk({ "/home/dev/.pi/agent/pi-guard.json": "{ nope" });
		expect(store.warnings[0]).toContain("not valid JSON");
	});
});
describe("a command that may run in two dirs", () => {
	test("offers each rule once, and the rule covers the call", () => {
		const s = askSample("cd /tmp/x; rm y");
		for (const o of s.plan.options) expect(new Set(o.rules.map((r) => JSON.stringify(r))).size).toBe(o.rules.length);
		const args = s.plan.options.find((o) => o.what === "args");
		expect(args && coversText("cd /tmp/x; rm y", args.rules, uiEnv.root, uiEnv)).toBe(true);
	});
});
