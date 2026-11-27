import { describe as group, expect, test } from "bun:test";
import { checkS3, hardDenyBash } from "../src/harddeny.ts";
import { parseCommand } from "../src/parse.ts";
import { conflicts, contains, describe, globContains, globMatch, matches, overlaps, parseRule, type Rule, type Subject } from "../src/rules.ts";

const env = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
const ROOT = env.root;
const rule = (s: unknown, d: Partial<Rule> = { pathGlob: `${ROOT}/**` }) => {
	const r = parseRule(s, env, d);
	if (!r.rule) throw new Error(`no rule from ${JSON.stringify(s)}: ${r.warnings.join("; ")}`);
	return r.rule;
};
const bash = (s: string, cwd = ROOT): Subject[] => parseCommand(s, cwd, env).commands.map((cmd) => ({ tool: "bash", cmd }));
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

group("holes the Z3 oracle found (test/z3.test.ts)", () => {
	const ed = (path: string): Subject => ({ tool: "edit", path });

	test("a combined short flag allowed by b is denied by a letter in a: not contained", () => {
		const a: Rule = { effect: "allow", tool: "bash", program: "ls", argv: [], extraArgs: true, flags: { deny: ["-r"] } };
		const b: Rule = { effect: "allow", tool: "bash", program: "ls", argv: [], extraArgs: true, flags: { allow: ["-rf"] } };
		expect(m(b, "ls -rf")).toBe(true);
		expect(m(a, "ls -rf")).toBe(false);
		expect(contains(a, b)).toBe(false);
		expect(contains(a, { ...b, flags: { allow: ["-n"] } })).toBe(true);
	});

	test("dir/** does not contain dir*, dir? or dir**: they match the sibling dirX", () => {
		for (const g of ["src*", "src?", "src**"]) {
			const b: Rule = { effect: "allow", tool: "edit", pathGlob: `${ROOT}/${g}` };
			expect(matches(b, ed(`${ROOT}/srcX`), env)).toBe(true);
			expect(globContains(`${ROOT}/src/**`, `${ROOT}/${g}`)).toBe(false);
		}
		expect(globContains(`${ROOT}/src/**`, `${ROOT}/src/*`)).toBe(true);
		expect(globContains(`${ROOT}/src/**`, `${ROOT}/src/x*`)).toBe(true);
		expect(globContains(`${ROOT}/src/**`, `${ROOT}/src`)).toBe(true);
	});

	test("dir ending in a slash: /x//** does not contain /x/foo (found by the Dafny proof)", () => {
		expect(matches({ effect: "allow", tool: "edit", pathGlob: "/x//**" }, ed("/x/foo"), env)).toBe(false);
		expect(globContains("/x//**", "/x/foo")).toBe(false);
		expect(globContains("/x//**", "/x//foo")).toBe(true);
		expect(globContains("/**", "/any/path")).toBe(true);
	});

	test("** crosses a newline like * does, so dir/** contains dir/* (found by the Dafny proof)", () => {
		const p = "/x/a\nb";
		expect(matches({ effect: "allow", tool: "edit", pathGlob: "/x/*" }, ed(p), env)).toBe(true);
		expect(matches({ effect: "allow", tool: "edit", pathGlob: "/x/**" }, ed(p), env)).toBe(true);
		expect(globContains("/x/**", "/x/*")).toBe(true);
	});

	test("? matches one character even outside the BMP, as the Dafny model reads strings (found by the differential test)", () => {
		const p = "/x/" + String.fromCodePoint(0x1f600) + ".ts";
		expect(matches({ effect: "deny", tool: "edit", pathGlob: "/x/?.ts" }, ed(p), env)).toBe(true);
		expect(globMatch("/x/?", "/x/" + String.fromCodePoint(0x1f600))).toBe(true);
		expect(globMatch("/x/?", "/x/ab")).toBe(false);
	});

	test("flags are read as getopt reads them: long-option prefixes and short clusters (found modelling U3)", () => {
		const hd = (cmd: string) => hardDenyBash(cmd, parseCommand(cmd, ROOT, env), env);
		for (const cmd of ["rm --recur -f /", "rm -r9 /", "chmod --rec 777 /", "git push --force-w origin main", "git push -4f origin main"]) expect([cmd, hd(cmd)]).toEqual([cmd, expect.any(String)]);
		expect(hd("rm -f /tmp/x")).toBeUndefined();
		const push = checkS3(rule("git push *", {}), env).rule as Rule;
		for (const cmd of ["git push --force-w origin dev", "git push --no-v origin dev", "git push origin dev"])
			expect([cmd, m(push, cmd)]).toEqual([cmd, false]);
		const status = { ...push, argv: ["status"] };
		expect(m(status, "git status")).toBe(true);
		for (const flag of ["--force-w", "--no-v"]) {
			expect(m({ ...status, flags: {} }, `git status ${flag}`)).toBe(true);
			expect([flag, m(status, `git status ${flag}`)]).toEqual([flag, false]);
		}
		const rm = checkS3(rule("rm *", {}), env).rule as Rule;
		expect([m(rm, "rm --recur x"), m(rm, "rm -r9 x"), m(rm, "rm -f x")]).toEqual([false, false, true]);
	});

	test("S3 narrows chgrp, and reads an allow list the way getopt does (found by the Dafny proof)", () => {
		const chgrp = checkS3(rule("chgrp *", {}), env).rule as Rule;
		expect([m(chgrp, "chgrp -R staff x"), m(chgrp, "chgrp staff x")]).toEqual([false, true]);
		const rm = checkS3(rule({ program: "rm", extraArgs: true, flags: { allow: ["-rf", "-f"] } }, {}), env).rule as Rule;
		expect([m(rm, "rm -rf x"), m(rm, "rm -f x")]).toEqual([false, true]);
	});

	test("a saved git push approval cannot skip diff review, including for force and delete refspecs", () => {
		const push = checkS3(rule("git push *", {}), env).rule as Rule;
		expect([m(push, "git push origin +feature"), m(push, "git push origin :old"), m(push, "git --git-dir x push origin +HEAD:f"), m(push, "git push origin feature")]).toEqual([false, false, false, false]);
		expect(m({ effect: "deny", tool: "bash", program: "git", argv: ["push"] }, "git push origin +feature")).toBe(true);
	});

	test("a readonly rule never matches an edit, so contains() may skip its path (found by the Dafny proof)", () => {
		const a: Rule = { effect: "allow", tool: "*", readonly: true, host: "h", pathGlob: "/x/**" };
		const b: Rule = { effect: "allow", tool: "*", readonly: true, host: "h" };
		expect(contains(a, b)).toBe(true);
		expect(matches(b, ed("/y/f"), env)).toBe(false);
		expect(matches(a, ed("/x/f"), env)).toBe(false);
	});

	test("a rule with argv: [] never matches an edit, so it does not contain an edit rule", () => {
		const a: Rule = { effect: "allow", tool: "*", argv: [] };
		const b: Rule = { effect: "allow", tool: "edit" };
		expect(matches(b, ed(`${ROOT}/a.ts`), env)).toBe(true);
		expect(matches(a, ed(`${ROOT}/a.ts`), env)).toBe(false);
		expect(contains(a, b)).toBe(false);
	});

	test("a bash deny rule applies in every directory, so it conflicts with an allow elsewhere", () => {
		const allow: Rule = { effect: "allow", tool: "bash", program: "git", argv: ["fetch"], extraArgs: true, net: true, pathGlob: "/q/**" };
		const deny: Rule = { effect: "deny", tool: "bash", program: "git", argv: ["fetch"], pathGlob: `${ROOT}/**` };
		expect(m(allow, "cd /q && git fetch")).toBe(true);
		expect(m(deny, "cd /q && git fetch")).toBe(true);
		expect(conflicts([allow, deny])).toHaveLength(1);
	});

	test("trusting a host conflicts with a deny rule for a read-only command on it", () => {
		const trust = rule("trust build-mac");
		const deny: Rule = { effect: "deny", tool: "bash", program: "git", argv: ["status"], host: "build-mac" };
		expect(conflicts([trust, deny])).toHaveLength(1);
		expect(conflicts([trust, { ...deny, host: "other" }])).toHaveLength(0);
	});

	test("trusting a host conflicts only with deny rules a read-only command can hit", () => {
		const trust = rule("trust build-mac");
		for (const text of ["deny rm", "deny git push", "deny git checkout", "deny npm install", "deny tart delete"]) {
			expect([text, conflicts([trust, rule(text)])]).toEqual([text, []]);
		}
		for (const text of ["deny cat", "deny git log", "deny git", "deny node", "deny tart list", "deny git branch"]) {
			expect([text, conflicts([trust, rule(text)])]).toEqual([text, [{ allow: trust, deny: rule(text) }]]);
		}
		expect(conflicts([trust, { effect: "ask", tool: "*" }])).toHaveLength(1);
	});
	test("edit rules clash whatever their host: matches() ignores the host of an edit", () => {
		const allow: Rule = { effect: "allow", tool: "edit" };
		const deny: Rule = { effect: "deny", tool: "edit", host: "build-mac" };
		expect(matches(allow, ed(`${ROOT}/a.ts`), env)).toBe(true);
		expect(matches(deny, ed(`${ROOT}/a.ts`), env)).toBe(true);
		expect(conflicts([allow, deny])).toHaveLength(1);
	});
});
