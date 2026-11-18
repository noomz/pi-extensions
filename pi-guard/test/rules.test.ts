import { describe as group, expect, test } from "bun:test";
import { parseCommand } from "../src/parse.ts";
import { conflicts, contains, describe, globContains, matches, overlaps, parseRule, type Rule, type Subject } from "../src/rules.ts";

const env = { root: "/home/dev/proj", home: "/home/dev" };
const ROOT = env.root;
const rule = (s: unknown, d: Partial<Rule> = { pathGlob: `${ROOT}/**` }) => {
	const r = parseRule(s, env, d);
	if (!r.rule) throw new Error(`no rule from ${JSON.stringify(s)}: ${r.warnings.join("; ")}`);
	return r.rule;
};
const bash = (s: string, cwd = ROOT): Subject[] => parseCommand(s, cwd, env.home).commands.map((cmd) => ({ tool: "bash", cmd }));
const m = (r: Rule, s: string, cwd = ROOT) => bash(s, cwd).some((x) => matches(r, x, env));

group("matches", () => {
	test("exact rule: no extra args or flags", () => {
		const r = rule("pnpm test");
		expect(m(r, "pnpm test")).toBe(true);
		expect(m(r, "cd packages/web && pnpm test")).toBe(true);
		expect(m(r, "pnpm test --watch")).toBe(false);
		expect(m(r, "pnpm testx")).toBe(false);
		expect(m(r, "pnpm test foo")).toBe(false);
	});

	test("wildcard rule takes extra args; path glob confines cwd and paths", () => {
		const r = rule("git status *");
		expect(m(r, "git status --short")).toBe(true);
		expect(m(r, "git status", "/tmp")).toBe(false);
		expect(m(r, "git status ../../etc")).toBe(false);
	});

	test("allow rules never match dynamic commands; deny rules do", () => {
		expect(m(rule("cat *"), "cat $FILE")).toBe(false);
		expect(m(rule("deny git push"), "git push $REMOTE")).toBe(true);
	});

	test("flags deny covers combined short flags", () => {
		const r: Rule = { effect: "allow", tool: "bash", program: "rm", argv: [], extraArgs: true, flags: { deny: ["-r"] }, pathGlob: `${ROOT}/**` };
		expect(m(r, "rm a.txt")).toBe(true);
		expect(m(r, "rm -rf build")).toBe(false);
	});

	test("net needs an explicit net rule", () => {
		expect(m({ ...rule("git fetch *"), net: false }, "git fetch origin")).toBe(false);
		expect(m({ ...rule("git fetch *"), net: true }, "git fetch origin")).toBe(true);
	});

	test("allow rules never cover protected writes", () => {
		const r = rule("echo *");
		expect(m(r, "echo x > .pi/pi-guard.json")).toBe(false);
		expect(matches(rule("edit **"), { tool: "edit", path: `${ROOT}/.pi/pi-guard.json` }, env)).toBe(false);
		expect(matches(rule("edit **"), { tool: "edit", path: `${ROOT}/src/a.ts` }, env)).toBe(true);
	});
});

group("contains / overlaps / conflicts", () => {
	test("globContains", () => {
		expect(globContains(`${ROOT}/**`, `${ROOT}/src/**`)).toBe(true);
		expect(globContains(`${ROOT}/src/**`, `${ROOT}/**`)).toBe(false);
		expect(globContains(`${ROOT}/**`, "/home/dev/other/**")).toBe(false);
		expect(globContains(`${ROOT}/**`, `${ROOT}/../x/**`)).toBe(false);
		expect(globContains(`${ROOT}/src/*.ts`, `${ROOT}/src/**`)).toBe(false);
	});

	test("worked example: any-args pnpm test contains exact pnpm test, not the reverse", () => {
		const exact = rule("pnpm test");
		const wide = rule("pnpm test *");
		expect(contains(wide, exact)).toBe(true);
		expect(contains(exact, wide)).toBe(false);
	});

	test("flag allow/deny lists", () => {
		const a: Rule = { effect: "allow", tool: "bash", program: "git", argv: ["push"], extraArgs: true, flags: { deny: ["--force"] }, pathGlob: `${ROOT}/**`, net: true };
		const b: Rule = { ...a, flags: { deny: ["--force", "-f"] } };
		const c: Rule = { ...a, flags: undefined };
		expect(contains(a, b)).toBe(true);
		expect(contains(a, c)).toBe(false);
		expect(contains(b, a)).toBe(false);
	});

	test("net, tool, program and scope", () => {
		const base: Rule = { ...rule("curl *"), net: false };
		expect(contains(base, { ...base, net: true })).toBe(false);
		expect(contains({ ...base, net: true }, base)).toBe(true);
		expect(contains(base, { ...base, pathGlob: undefined })).toBe(false);
		expect(contains({ ...base, pathGlob: undefined }, base)).toBe(true);
		expect(contains(rule("edit src/**"), rule("write src/a.ts"))).toBe(false);
		expect(contains(rule("git *"), rule("git status *"))).toBe(true);
	});

	test("contains is sound against matches on samples", () => {
		const rules = ["pnpm test", "pnpm test *", "git *", "git status *", "git status", "rm *", "ls *"].map((s) => rule(s));
		const cmds = ["pnpm test", "pnpm test --watch", "git status", "git status -s", "git push", "rm a", "rm -rf a", "ls", "ls src"];
		for (const a of rules)
			for (const b of rules) {
				if (!contains(a, b)) continue;
				for (const c of cmds) if (m(b, c)) expect([describe(a), describe(b), c, m(a, c)]).toEqual([describe(a), describe(b), c, true]);
			}
	});

	test("conflicts and overlaps", () => {
		const allow = rule("pnpm *");
		const deny = rule("deny pnpm publish");
		const other = rule("deny git push");
		expect(overlaps(allow, deny)).toBe(true);
		expect(overlaps(allow, other)).toBe(false);
		expect(overlaps(rule("pnpm test"), deny)).toBe(false);
		expect(conflicts([allow, deny, other]).length).toBe(1);
	});
});

group("lenient parser", () => {
	test("plain forms", () => {
		expect(rule("pnpm test")).toMatchObject({ effect: "allow", program: "pnpm", argv: ["test"], extraArgs: false });
		expect(rule("git status *")).toMatchObject({ program: "git", argv: ["status"], extraArgs: true });
		expect(rule("edit src/**")).toMatchObject({ tool: "edit", pathGlob: `${ROOT}/src/**` });
		expect(rule("Bash(npm run build *)")).toMatchObject({ program: "npm", argv: ["run", "build"], extraArgs: true });
		expect(rule("deny: git push")).toMatchObject({ effect: "deny", program: "git", argv: ["push"] });
		expect(rule("git push *")).toMatchObject({ net: true });
		expect(rule("pnpm test").net).toBeUndefined();
	});

	test("prose-ish form gives a warning, not an error", () => {
		const r = parseRule("pnpm test is fine in this project, any filter", env);
		expect(r.rule).toMatchObject({ program: "pnpm", argv: ["test"], extraArgs: true, pathGlob: `${ROOT}/**` });
		expect(r.warnings.length).toBeGreaterThan(0);
	});

	test("unknown keys and bad values warn, never throw", () => {
		const r = parseRule({ program: "ls", extraArgs: "yes", colour: "blue", effect: "maybe" }, env);
		expect(r.rule?.program).toBe("ls");
		expect(r.warnings.join("\n")).toContain('unknown key "colour"');
		expect(r.warnings.join("\n")).toContain("unknown effect");
		expect(r.warnings.join("\n")).toContain("extraArgs");
		expect(parseRule(42, env).warnings.length).toBe(1);
		expect(parseRule("", env).rule).toBeUndefined();
		expect(parseRule("npm run test*", env).warnings[0]).toContain("partial-word");
		expect(parseRule("pnpm test && rm -rf /", env).rule).toMatchObject({ program: "pnpm", argv: ["test"] });
		expect(parseRule({ rule: "git log *", effect: "allow", junk: 1 }, env).rule).toMatchObject({ program: "git", argv: ["log"] });
	});
});
