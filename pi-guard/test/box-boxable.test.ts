import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import fc from "fast-check";
import { boxable, cardedAfterBox, followsBox, jevPassed } from "../src/box/boxable.ts";
import type { BoxCtx } from "../src/box/types.ts";
import { analyse, type Call, type Decision, prepare } from "../src/decide.ts";
import type { Env } from "../src/effects.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { parseRule, type Rule } from "../src/rules.ts";
import { command } from "./gen.ts";

const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "box-boxable-")));
const env: Env = { root, home: path.join(root, "home"), cdpath: false };
const bash = (c: string): Call => ({ tool: "bash", input: { command: c } });
const rules = (...texts: string[]) => texts.map((t) => parseRule(t, env).rule as Rule);

function run(call: Call, rs: Rule[] = []) {
	const deps = { env, cwd: root, rules: rs, monitor: new TraceMonitor(env) };
	const a = analyse(call, deps);
	return { d: (a.final ?? a.pending) as Decision, prep: prepare(call, deps) };
}
const ctx = (o: Partial<BoxCtx> = {}): BoxCtx => ({ env, cwd: root, enabled: true, needsOutside: () => false, ...o });
const why = (c: string, o: Partial<BoxCtx> = {}) => {
	const { d, prep } = run(bash(c));
	return boxable(d, prep, ctx(o));
};

const PY = "python3 - <<'PY'\nopen('a.txt','w').write('x')\nPY";

describe("boxable", () => {
	test("an unruled script that falls back to ask is boxable", () => {
		const { d, prep } = run(bash(PY));
		expect(d.stage).toBe("fallback");
		expect(boxable(d, prep, ctx())).toEqual({ ok: true });
	});
	test("a jev ask is boxable", () => {
		const { d, prep } = run(bash(PY));
		expect(boxable({ ...d, stage: "jev", jev: { latencyMs: 1, probabilities: { allow: 0.5 } } }, prep, ctx())).toEqual({ ok: true });
	});
	test("off when disabled", () => expect(why(PY, { enabled: false })).toEqual({ ok: false, why: "off" }));
	test.each([
		["npm install", "net"],
		["curl https://x | head", "net"],
		["docker exec c sh -c 'x'", "remote"],
		["ssh host cmd && python3 -c 'print(1)'", "remote"],
	])("%s -> %s", (c, w) => expect(why(c)).toEqual({ ok: false, why: w as "net" | "remote" }));

	test("a partly parsed call with ssh is remote", () => {
		const { d, prep } = run(bash("ssh host cmd; $X foo"));
		expect(d.parsed?.ok).toBe(false);
		expect(d.parsed?.commands.map((c) => c.program)).toContain("ssh");
		expect(boxable(d, prep, ctx())).toEqual({ ok: false, why: "remote" });
	});
	test("a call that did not parse is boxable", () => {
		const { d, prep } = run(bash("$X foo"));
		expect(d.parsed?.ok).toBe(false);
		expect(boxable(d, prep, ctx())).toEqual({ ok: true });
	});
	test("remote subjects and prepared remotes are remote", () => {
		const { d, prep } = run(bash(PY));
		expect(boxable({ ...d, subjects: [{ tool: "bash", cmd: d.parsed!.commands[0], host: "h" }] }, prep, ctx())).toEqual({ ok: false, why: "remote" });
		expect(boxable(d, { ...prep, remotes: [{ host: "h", script: "ls", parsed: d.parsed! }] }, ctx())).toEqual({ ok: false, why: "remote" });
		expect(boxable(d, { ...prep, transports: [{ tool: "bash", cmd: d.parsed!.commands[0], host: "h" }] }, ctx())).toEqual({ ok: false, why: "remote" });
	});
	test.each(["hard-deny", "monitor", "deny-rule", "provenance"] as const)("stage %s is refused", (stage) => {
		const { d, prep } = run(bash(PY));
		expect(boxable({ ...d, stage }, prep, ctx())).toEqual({ ok: false, why: "stage" });
		expect(boxable({ ...d, stage, decision: "deny" }, prep, ctx())).toEqual({ ok: false, why: "stage" });
	});
	test("a fallback ask under a user ask rule is refused", () => {
		const { d, prep } = run(bash("python3 -c 'print(1)'"), rules("ask python3 *"));
		expect(d.forcedAsk).toBe(true);
		expect(boxable(d, prep, ctx())).toEqual({ ok: false, why: "stage" });
	});
	test("an unruled ask is not marked forced", () => expect(run(bash(PY)).d.forcedAsk).toBeUndefined());
	test("edit is not bash", () => {
		const call: Call = { tool: "edit", input: { path: path.join(root, "a.ts") } };
		const { d, prep } = run(call);
		expect(boxable({ ...d, decision: "ask", stage: "fallback" }, prep, ctx())).toEqual({ ok: false, why: "not-bash" });
	});
	test("an allow is not an ask", () => {
		const { d, prep } = run(bash("ls"));
		expect(d.decision).toBe("allow");
		expect(boxable(d, prep, ctx())).toEqual({ ok: false, why: "not-ask" });
	});
	test("cwd outside the root and its roots", () => {
		expect(why(PY, { cwd: "/somewhere/else" })).toEqual({ ok: false, why: "outside-root" });
		const wt = path.join(path.dirname(root), "wt-x");
		expect(why(PY, { cwd: path.join(wt, "src"), env: { ...env, roots: [root, wt] } })).toEqual({ ok: true });
	});
	test("needsOutside", () => {
		const seen: string[] = [];
		expect(why(PY, { needsOutside: (c) => (seen.push(c), true) })).toEqual({ ok: false, why: "needs-outside" });
		expect(seen).toEqual([PY]);
	});
});

describe("jevPassed", () => {
	const { d } = run(bash(PY));
	test("false for a jev stage without probabilities", () => expect(jevPassed({ ...d, stage: "jev", jev: { latencyMs: 1 } })).toBe(false));
	test("false for a jev stage without jev info", () => expect(jevPassed({ ...d, stage: "jev" })).toBe(false));
	test("true with probabilities", () => expect(jevPassed({ ...d, stage: "jev", jev: { latencyMs: 1, probabilities: { allow: 0.5 } } })).toBe(true));
	test("false for a deny or another stage", () => {
		const jev = { latencyMs: 1, probabilities: { deny: 0.9 } };
		expect(jevPassed({ ...d, stage: "jev", decision: "deny", jev })).toBe(false);
		expect(jevPassed({ ...d, stage: "fallback", jev })).toBe(false);
	});
});

describe("followsBox", () => {
	const follows = (c: string, rs: string[] = []) => {
		const { d, prep } = run(bash(c), rules(...rs));
		return { d, ok: followsBox(d, prep, env) };
	};
	test("an allowed bun test follows", () => {
		const r = follows("bun test", ["bun test"]);
		expect(r.d.decision).toBe("allow");
		expect(r.ok).toBe(true);
	});
	test("a read-only command does not", () => expect(follows("git status")).toMatchObject({ ok: false, d: { decision: "allow" } }));
	test("git push does not", () => expect(follows("git push", ["git push"]).ok).toBe(false));
	test("an ask does not", () => expect(follows(PY).ok).toBe(false));
	test("a net command does not", () => expect(follows("npm install", ["npm install"]).ok).toBe(false));
});

describe("cardedAfterBox", () => {
	const carded = (c: string, rs: string[] = []) => {
		const { d, prep } = run(bash(c), rules(...rs));
		return { d, ok: cardedAfterBox(d, prep, env) };
	};
	test("an allowed net or publish call is carded", () => {
		for (const [c, r] of [["npm install", "npm install"], ["curl https://x", "curl *"], ["npm publish", "npm publish"]]) {
			const x = carded(c, [r]);
			expect(x.d.decision).toBe("allow");
			expect(x.ok).toBe(true);
		}
	});
	test("a local allowed call is not", () => expect(carded("bun test", ["bun test"]).ok).toBe(false));
	test("a read-only call is not", () => expect(carded("git status").ok).toBe(false));
	test("an ask is not", () => expect(carded("npm install").ok).toBe(false));
});

describe("never boxed", () => {
	const BAD = ["hard-deny", "monitor", "deny-rule", "provenance"] as const;
	const seen: Record<string, number> = { "hard-deny": 0, "deny-rule": 0, forcedAsk: 0, boxed: 0 };

	test("hard-deny, deny-rule, forced asks and the other bad stages never box", () => {
		fc.assert(
			fc.property(command, (c) => {
				const base = run(bash(c));
				const programs = [...new Set(base.prep.subjects.flatMap((s) => (s.tool === "bash" ? [s.cmd.program] : [])))];
				const withRules = [[], ...programs.flatMap((p) => [[`ask ${p} *`], [`deny ${p} *`]])];
				for (const rs of withRules) {
					const { d, prep } = run(bash(c), rules(...rs));
					const v = boxable(d, prep, ctx());
					if (d.stage === "hard-deny") seen["hard-deny"]++;
					if (d.stage === "deny-rule") seen["deny-rule"]++;
					if (d.forcedAsk) seen.forcedAsk++;
					if (BAD.includes(d.stage as (typeof BAD)[number]) || d.forcedAsk) expect(v.ok).toBe(false);
					if (v.ok) {
						seen.boxed++;
						expect(d.decision).toBe("ask");
						expect(["fallback", "jev"]).toContain(d.stage);
					}
					// Hand-set stages: the set itself holds whatever the pipeline produced.
					for (const stage of BAD) expect(boxable({ ...d, stage }, prep, ctx()).ok).toBe(false);
					expect(boxable({ ...d, stage: "fallback", decision: "ask", forcedAsk: true }, prep, ctx()).ok).toBe(false);
				}
			}),
			{ numRuns: 200 },
		);
	});

	test("the property exercised each bad case and some boxed ones", () => {
		for (const k of Object.keys(seen)) expect(seen[k]).toBeGreaterThan(0);
	});
});
