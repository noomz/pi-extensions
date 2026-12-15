import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { analyse, type Call, type Decision } from "../src/decide.ts";
import type { Env } from "../src/effects.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { lifecycleOf } from "../src/route.ts";
import { parseRule, type Rule } from "../src/rules.ts";
import type { ScriptEntry, ScriptMatch } from "../src/scripts.ts";

/** SPEC-decidable V26: lifecycle effects belong to the request, not to the stage that allowed it. */
const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "route-")));
const env: Env = { root, home: path.join(root, "home"), cdpath: false };
const bash = (c: string): Call => ({ tool: "bash", input: { command: c } });
const rules = (...texts: string[]) => texts.map((t) => parseRule(t, env).rule as Rule);
const decided = (c: string, rs: Rule[] = []): Decision => {
	const a = analyse(bash(c), { env, cwd: root, rules: rs, monitor: new TraceMonitor(env) });
	return (a.final ?? a.pending) as Decision;
};
const STAGES: Decision["stage"][] = ["builtin", "rule", "jev", "fallback", "script-allow", "folder-trust", "monitor", "provenance"];

describe("lifecycleOf", () => {
	test("is the same whichever stage allowed the request", () => {
		for (const [c, rs] of [["ls", []], ["npm test", rules("npm test")], ["python3 x.py > out.txt", []], ["echo hi > /tmp/a", []]] as [string, Rule[]][]) {
			const d = decided(c, rs);
			const want = lifecycleOf(d, env);
			for (const stage of STAGES) expect(lifecycleOf({ ...d, stage, decision: "allow" }, env)).toEqual(want);
		}
	});
	test("a pinned script is active when a card or the box allowed its request, not only on script-allow", () => {
		const entry = { path: path.join(root, "build.sh"), runner: null, sha256: `sha256:${"0".repeat(64)}` } as unknown as ScriptEntry;
		const sm = { status: "allow", entry } as unknown as ScriptMatch;
		const d = { ...decided("./build.sh && curl https://x.dev"), scriptMatches: [sm, { status: "none" } as ScriptMatch] };
		for (const stage of ["fallback", "jev", "script-allow"] as const) expect(lifecycleOf({ ...d, stage, decision: "allow" }, env).activeScripts).toEqual([entry]);
	});
	test("cardFree only when every subject is built-in or folder covered: a saved rule never makes a request card-free", () => {
		expect(lifecycleOf(decided("ls"), env).cardFree).toBe(true);
		expect(lifecycleOf(decided("npm test", rules("npm test")), env).cardFree).toBe(false);
		expect(lifecycleOf(decided("python3 x.py"), env).cardFree).toBe(false);
	});
	test("home build caches are never writable in the box", () => {
		for (const stage of STAGES) expect(lifecycleOf({ ...decided("python3 x.py"), stage }, env).caches).toBe(false);
	});
});

describe("lifecycleOf in the env analyse() used", () => {
	const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "route-trust-")));
	const notes = path.join(base, "home", "notes");
	fs.mkdirSync(path.join(base, "proj"), { recursive: true });
	fs.mkdirSync(notes, { recursive: true });
	const trusting: Env = { root: path.join(base, "proj"), home: path.join(base, "home"), cdpath: false, trustedDirs: () => [{ path: notes }] };
	const d: Decision = { decision: "allow", stage: "folder-trust", reason: "", subjects: [{ tool: "write", path: path.join(notes, "a.md") }], envelope: true };
	test("a write in a trusted folder is card-free only while folder trust applies (monitor.fileTrustEnv)", () => {
		expect(lifecycleOf(d, trusting).cardFree).toBe(true);
		expect(lifecycleOf(d, { ...trusting, fileTrustDisabled: true, trustedDirs: undefined }).cardFree).toBe(false);
	});
});
