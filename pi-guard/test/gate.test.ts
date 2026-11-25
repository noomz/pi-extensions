import { describe, expect, test } from "bun:test";
import { analyse } from "../src/decide.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { planOffers } from "../src/offers.ts";
import { parseCommand } from "../src/parse.ts";
import { bashSubjects } from "../src/remote.ts";
import { parseRule, type Rule } from "../src/rules.ts";

const env = { root: "/home/dev/proj", home: "/home/dev" };
const rule = (text: string, effect: Rule["effect"] = "allow") => ({ ...(parseRule(text, env).rule as Rule), effect });

function run(command: string, rules: Rule[] = []) {
	const a = analyse({ tool: "bash", input: { command } }, { env, cwd: env.root, rules, monitor: new TraceMonitor(env) });
	const d = (a.final ?? a.pending) as NonNullable<typeof a.final>;
	const parsed = parseCommand(command, env.root, env.home);
	const offers = planOffers(bashSubjects(parsed).subjects, parsed, rules, env, true);
	return { d, offers };
}

describe("a call takes its strictest subject's gate", () => {
	test("a read-only command next to an uncovered one asks, and only the uncovered one needs a rule", () => {
		const { d, offers } = run("ls && pnpm test");
		expect([d.decision, d.stage, d.envelope]).toEqual(["ask", "fallback", true]);
		expect(offers.uncovered.map((s) => s.tool === "bash" && s.cmd.program)).toEqual(["pnpm"]);
	});

	test("a rule-covered command next to an uncovered one asks and names the near misses", () => {
		const pnpm = rule("pnpm test");
		const { d, offers } = run("pnpm test && pnpm build", [pnpm]);
		expect([d.decision, d.stage]).toEqual(["ask", "fallback"]);
		expect(d.nearMisses).toEqual([pnpm]);
		expect(offers.uncovered.map((s) => s.tool === "bash" && s.cmd.args.join(" "))).toEqual(["build"]);
	});

	test("a call is allowed by rule when a saved rule covers any of its commands, and by builtin when every command only reads", () => {
		expect(run("ls && pnpm test", [rule("pnpm test")]).d.stage).toBe("rule");
		expect(run("ls && cat README.md").d.stage).toBe("builtin");
	});

	test("a sensitive command next to a plain one leaves the envelope with the sensitive command's reason", () => {
		const { d } = run("pnpm test && git push origin main");
		expect([d.decision, d.envelope, d.envelopeReason]).toEqual(["ask", false, "git: net, push"]);
	});

	test("a command in a container next to a plain one is approved one at a time", () => {
		const { d, offers } = run("pnpm test && docker exec web ls");
		expect(d.envelopeReason).toBe("docker: remote-exec");
		expect(offers.reason).toBe("runs a command on another machine; approved one at a time");
		expect(offers.options).toEqual([]);
	});

	test("a remote copy is approved one at a time, and a delete beside it is reported first", () => {
		expect(run("pnpm test && scp a.txt mbp14:/tmp/").offers.reason).toBe("copies files to or from another machine; approved one at a time");
		expect(run("scp a.txt mbp14:/tmp/ && rm -rf dist").offers.reason).toBe("commands that delete are approved one at a time");
	});

	test("a plain ssh call stays outside the envelope although its remote command only reads", () => {
		const { d } = run("ssh mbp14 ls");
		expect([d.decision, d.envelope, d.envelopeReason]).toEqual(["ask", false, "ssh: net, remote-exec"]);
	});

	test("a saved deny rule wins over a covered read in the same call", () => {
		const { d } = run("ls && pnpm test", [rule("pnpm test", "deny")]);
		expect([d.decision, d.stage]).toEqual(["deny", "deny-rule"]);
	});

	test("a saved ask rule keeps a call of covered commands out of the envelope", () => {
		const { d } = run("ls && pnpm test", [rule("pnpm test"), rule("pnpm test", "ask")]);
		expect([d.decision, d.envelope, d.envelopeReason]).toEqual(["ask", false, "a saved ask rule matches"]);
	});
});
