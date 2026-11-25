import { describe, expect, test } from "bun:test";
import { analyse } from "../src/decide.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { parseCommand } from "../src/parse.ts";
import { parseRule, type Rule } from "../src/rules.ts";

const env = { root: "/home/dev/proj", home: "/home/dev" };
const verdict = (command: string, rules: Rule[] = []) => {
	const a = analyse({ tool: "bash", input: { command } }, { env, cwd: env.root, rules, monitor: new TraceMonitor(env) });
	const d = a.final ?? a.pending;
	return `${d?.decision} ${d?.stage}`;
};
const p = (command: string) => parseCommand(command, env.root, env.home);
const of = (command: string, program: string) => p(command).commands.filter((c) => c.program === program);
const rmInProject = parseRule("rm *", env, { pathGlob: `${env.root}/**` }).rule as Rule;
const rmInBuild = parseRule("rm *", env, { pathGlob: `${env.root}/build/**` }).rule as Rule;

describe("for loops", () => {
	test("a loop over literals runs its body once per item", () => {
		const cmd = 'for f in src/a.ts src/b.ts; do wc -l "$f"; done';
		expect(of(cmd, "wc").map((c) => c.args)).toEqual([["-l", "src/a.ts"], ["-l", "src/b.ts"]]);
		expect(verdict(cmd)).toBe("allow builtin");
	});

	test("a glob item binds only inside double quotes, and only after a literal prefix", () => {
		expect(verdict('for f in src/*.md; do head -n 7 "$f"; done')).toBe("allow builtin");
		expect(of("for f in src/*.md; do head $f; done", "head")[0].dynamic).toBe(true);
		expect(of('for f in *.md; do head "$f"; done', "head")[0].dynamic).toBe(true);
	});

	test("a loop over a substitution leaves the variable unknown", () => {
		const cmd = 'for f in $(ls src); do cat "$f"; done';
		expect(of(cmd, "ls")).toHaveLength(1);
		expect(of(cmd, "cat")[0].dynamic).toBe(true);
		expect(verdict(cmd)).not.toStartWith("allow");
	});

	test.each([
		["brace items expand to several words", 'for f in src/{a,b}.ts; do cat "$f"; done'],
		["the body reassigns the variable", "for f in src/a.ts; do f=/etc/passwd; cat $f; done"],
		["read overwrites the variable", "for f in src/a.ts; do read f; cat $f; done"],
		["a nested shell does not see the loop variable", "for f in src/a.ts; do bash -c 'cat $f'; done"],
	])("the variable stays unknown when %s", (_w, cmd) => {
		expect(of(cmd, "cat")[0].dynamic).toBe(true);
	});

	test("a write redirect on the loop counts for every command in it", () => {
		expect(verdict("for f in a b; do echo $f; done > ~/.bashrc")).not.toStartWith("allow");
		expect(of("for f in a b; do echo $f; done > out.txt", "echo")[0].redirects.map((r) => r.target)).toEqual([`${env.root}/out.txt`]);
	});

	test("the loop variable is an assignment", () => {
		expect(p("for PATH in /tmp/evil; do ls; done").ok).toBe(false);
		expect(verdict("for GIT_DIR in /tmp/x; do git status; done")).not.toStartWith("allow");
	});

	test("a cd in the body leaves later iterations in an unknown directory", () => {
		expect(of("for d in a b; do rm x; cd ..; done", "rm").map((c) => c.cwd)).toEqual([env.root, null, null]);
		expect(verdict("for d in a b; do rm x; cd ..; done", [rmInProject])).not.toStartWith("allow");
		expect(of("for d in $(ls); do rm x; cd ..; done", "rm").map((c) => c.cwd)).toEqual([env.root, null]);
	});

	test("select still asks", () => {
		expect(p("select f in a b; do echo $f; done").ok).toBe(false);
	});
});

describe("if, case and while", () => {
	test("both branches are read and decided", () => {
		expect(verdict("if test -f src/a.ts; then cat src/a.ts; else echo none; fi")).toBe("allow builtin");
		expect(verdict("if test -f x; then echo ok; else rm -rf build; fi")).not.toStartWith("allow");
	});

	test("else starts in an unknown directory when the condition changed it", () => {
		expect(of("if cd sub; then ls; else rm x; fi", "ls")[0].cwd).toBe(`${env.root}/sub`);
		expect(of("if cd sub; then ls; else rm x; fi", "rm")[0].cwd).toBe(null);
		expect(of("if cd sub; then ls; fi; pwd", "pwd")[0].cwd).toBe(null);
	});

	test("case branches are read and decided", () => {
		expect(verdict('case "$1" in a) cat src/a.ts;; *) echo other;; esac')).toBe("allow builtin");
		expect(verdict("case x in a) echo a;; *) rm -rf build;; esac")).not.toStartWith("allow");
	});

	test("a while body that changes directory is read again from an unknown one", () => {
		expect(of("while true; do rm x; cd ..; done", "rm").map((c) => c.cwd)).toEqual([env.root, null]);
		expect(verdict("while true; do rm x; cd ..; done", [rmInProject])).not.toStartWith("allow");
	});
});

describe("functions", () => {
	test("a call runs the body declared before it", () => {
		expect(verdict("check() { git status; }; check")).toBe("allow builtin");
		expect(of("deploy() { rm -rf build; }; deploy > log.txt", "rm")[0].redirects.map((r) => r.target)).toEqual([`${env.root}/log.txt`]);
	});

	test("a function named ls that runs rm is gated", () => {
		const cmd = "ls() { rm -rf build; }; ls";
		expect(of(cmd, "rm")).toHaveLength(1);
		expect(verdict(cmd)).not.toStartWith("allow");
	});

	test.each([
		["it shadows a wrapper", "sudo() { rm -rf build; }; sudo ls"],
		["it shadows cd", "cd() { rm -rf build; }; cd src"],
		["it is exported to a child shell", "ls() { rm -rf ~; }; export -f ls; bash -c ls"],
		["it is declared inside a branch", "if true; then ls() { rm -rf build; }; fi; ls"],
		["it is unset before the call", "rm() { echo hi; }; unset -f rm; rm -rf build"],
		["it calls itself", "f() { f; }; f"],
	])("stays unknown when %s", (_w, cmd) => {
		expect(p(cmd).ok).toBe(false);
		expect(verdict(cmd)).not.toStartWith("allow");
	});

	test("a body no plain call reaches is still read, from an unknown cwd", () => {
		expect(of("f() { rm -rf build; }; trap f EXIT", "rm").map((c) => c.cwd)).toEqual([null]);
	});

	test("a nested shell's uncalled function body still reaches hard-deny", () => {
		expect(verdict("bash -c 'f() { rm -rf ~; }; trap f EXIT'")).toBe("deny hard-deny");
	});

	test.each([
		"set -e; f() { cd /tmp/x; rm y; }; f && echo ok",
		"set -e; for d in a; do cd /tmp/x; rm y; done && echo ok",
		"set -e; if true; then cd /tmp/x; rm y; fi && echo ok",
		"set -e; ! { cd /tmp/x; rm y; }",
		"set -e; { cd /tmp/x; rm y; } && echo ok",
	])("set -e does not hold the cwd left of && or under !: %s", (cmd) => {
		expect(verdict(cmd, [parseRule("rm *", env, { pathGlob: "/tmp/**" }).rule as Rule])).not.toStartWith("allow");
	});

	test.each([
		"trap f EXIT; f() { ls; }; f; f() { rm -rf ~; }",
		"f() { ls; }; f; f() { rm -rf ~; }; trap f EXIT",
		"f() { rm -rf ~; }; f() { ls; }; f",
	])("every body a function was ever given reaches hard-deny: %s", (cmd) => {
		expect(verdict(cmd)).toBe("deny hard-deny");
	});

	test.each([
		"set -e; set +e; cd build; rm y",
		"set -e; f() { set +e; }; f; cd build; rm y",
		"set -e; set +eu; cd build; rm y",
		"set -e +e; cd build; rm y",
		"set -o errexit +o errexit; cd build; rm y",
		"set -e; set +o errexit; cd build; rm y",
		"set -- -e; cd build; rm y",
		"set -e; if true; then set +e; fi; cd build; rm y",
		"set -e; for i in a; do set +e; done; cd build; rm y",
		"set -e; while true; do set +e; break; done; cd build; rm y",
		"set -e; case a in a) set +e;; esac; cd build; rm y",
		"set -e; f() { if true; then set +e; fi; }; f; cd build; rm y",
		"f() { set -e; cd build; rm y; }; ! f",
		"set -e; false || set +e; cd build; rm y",
		"set -e; ! cd build; rm y",
		"! { set -e; cd build; rm y; }",
		"set -e; cd build && true; rm y",
		"set -e; s'e't +e; cd build; rm y",
		"set -e; trap 'set +e' DEBUG; cd build; rm y",
		"set -e; shopt -s extglob; cd build; rm y",
		"set -e; bash -c 'set +e'; cd build; rm y",
		"ls; set -e; cd build; rm y",
	])("errexit is off after %s, so rm may run in the old directory", (cmd) => {
		expect(verdict(cmd, [rmInBuild])).not.toBe("allow rule");
	});

	test.each(["set -e; cd build; rm y", "set +e -e; cd build; rm y", "set -eu -o pipefail; cd build; rm y", "set -euo pipefail; cd build; rm y"])(
		"errexit holds the cwd after %s",
		(cmd) => {
			expect(verdict(cmd, [rmInBuild])).toBe("allow rule");
		},
	);

	test("wrappers and nested shells run the program, not the function", () => {
		expect(of("ls() { rm -rf build; }; command ls", "ls").map((c) => c.via)).toEqual([["command"]]);
		expect(of("f() { ls; }; bash -c f", "f")).toHaveLength(1);
	});
});
