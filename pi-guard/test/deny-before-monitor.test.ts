/** SPEC-decidable B23 / V19: a saved deny rule answers before the monitor, whose verdict a person may answer on a card. */
import { expect, test } from "bun:test";
import { analyse } from "../src/decide.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { parseRule, type Rule } from "../src/rules.ts";

const env = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
const deny = (text: string): Rule => ({ ...(parseRule(text, env).rule as Rule), effect: "deny" });

test("under taint, a call a deny rule matches is denied by the rule, not carded by the monitor", () => {
	const monitor = new TraceMonitor(env);
	monitor.observe({ tool: "read", path: `${env.home}/.ssh/id_ed25519` });
	const d = analyse({ tool: "bash", input: { command: "git push origin main" } }, { env, cwd: env.root, rules: [deny("git push *")], monitor }).final;
	expect([d?.decision, d?.stage]).toEqual(["deny", "deny-rule"]);
});

test("under taint with no deny rule, the monitor still answers", () => {
	const monitor = new TraceMonitor(env);
	monitor.observe({ tool: "read", path: `${env.home}/.ssh/id_ed25519` });
	const d = analyse({ tool: "bash", input: { command: "git push origin main" } }, { env, cwd: env.root, rules: [], monitor }).final;
	expect([d?.decision, d?.stage]).toEqual(["deny", "monitor"]);
});
