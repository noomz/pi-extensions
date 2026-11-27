import { describe, expect, test } from "bun:test";
import { analyse, decidePaused } from "../src/decide.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { parseCommand } from "../src/parse.ts";
import { parseRule, type Rule } from "../src/rules.ts";

const env = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
const verdict = (command: string, rules: Rule[] = [], e = env) => {
	const a = analyse({ tool: "bash", input: { command } }, { env: e, cwd: e.root, rules, monitor: new TraceMonitor(e) });
	const d = a.final ?? a.pending;
	return `${d?.decision} ${d?.stage}`;
};
const p = (command: string) => parseCommand(command, env.root, env);
const of = (command: string, program: string) => p(command).commands.filter((c) => c.program === program);
const rmInProject = parseRule("rm *", env, { pathGlob: `${env.root}/**` }).rule as Rule;
const rmInBuild = parseRule("rm *", env, { pathGlob: `${env.root}/build/**` }).rule as Rule;

test.each([["/tmp/x/break", "break"], ["./continue", "continue"], ["./return", "return"], ["./exit", "exit"]])("a path-qualified %s keeps its subject and saved deny", (argv0, program) => {
	const cmd = `ls; ${argv0}`;
	expect(p(cmd).commands.map(c => c.argv0)).toEqual(["ls", argv0]);
	expect(verdict(cmd, [{ effect: "deny", tool: "bash", program }])).toBe("deny deny-rule");
});

test("an exhausted walk blocks a saved-denied suffix, including on a host or while paused", () => {
	const script = ":; ".repeat(20_000) + "blocked-task";
	const rules: Rule[] = [{ effect: "deny", tool: "bash", program: "blocked-task" }];
	const deps = { env, cwd: env.root, rules, monitor: new TraceMonitor(env) };
	for (const command of [script, `ssh build '${script}'`]) {
		const call = { tool: "bash", input: { command } };
		for (const decision of [analyse(call, deps).final, decidePaused(call, deps)]) {
			expect(decision).toMatchObject({ decision: "deny", stage: "hard-deny", reason: expect.stringMatching(/walk.*budget/i) });
		}
	}
}, 30_000);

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

	test.each([
		"set -e; [[ -d build ]] && cd build; rm y",
		"set -e; false && cd build; rm y",
		"set -e; [ -d build ] && pushd build; rm y",
		"set -e; cd build & rm y",
		"set -e; cd build &\nrm y",
		"CDPATH=/tmp cd build && rm y",
		"export CDPATH=/tmp; cd build && rm y",
		"declare CDPATH=/tmp; cd build && rm y",
		"CDPATH=/tmp; cd build && rm y",
		'declare CD"PATH=/tmp"; cd build && rm y',
		"export $'CD\\x50ATH=/tmp'; cd build && rm y",
		'v=x; export "$v"; cd build && rm y',
		"export CDPA{T,}H=/tmp; cd build && rm y",
		"declare -x CDPA{T,}H=/tmp; cd build && rm y",
		"export CD{PATH,X}=/tmp; cd build && rm y",
		'n=CD; declare -n r="${n}PATH"; r=/tmp; cd build && rm y',
		"declare -n r=CD{X,PATH}; r=/tmp; cd build && rm y",
		"f() { cd build && rm y; }; read -r CDPATH <<< /tmp; f",
		"x=CDPATH=1; (( x )); cd build && rm y",
		": ${CDPATH:=/tmp}; cd build && rm y",
		'echo "${CDPATH:=/tmp}"; cd build && rm y',
		'echo "$x"; printf "$f" CDPATH /tmp; cd build && rm y',
		"printf -v CDPATH /tmp; cd build && rm y",
		"env CDPATH=/tmp bash -c 'cd build && rm y'",
		"bash -c 'CDPATH=/tmp; cd build && rm y'",
		"x=CDPATH=7; [[ -v a[x] ]]; cd build && rm y",
		"a=1; x=CDPATH=7; test -v 'a[x]'; cd build && rm y",
		"x=CDPATH=7; unset 'a[x]'; cd build && rm y",
		"a[0]=1; x='a[CDPATH=7]'; : \"${!x}\"; cd build && rm y",
		"echo hi {CDPATH}>/dev/null; cd build && rm y",
		"env HOME=/tmp bash -c 'cd build && rm y'",
	])("%s may run rm outside build", (cmd) => {
		expect(verdict(cmd, [rmInBuild])).not.toBe("allow rule");
	});

	test.each(["set -e; cd build; rm y", "set -e; cd ./build && rm y", "cd build && rm y", "cd ./build && rm y", "X=1; cd build && rm y", "echo hi; cd build && rm y", "export CDPATH=/tmp; cd ./build && rm y"])(
		"%s keeps rm in build",
		(cmd) => {
			expect(verdict(cmd, [rmInBuild])).toBe("allow rule");
		},
	);

	test.each(["HOME=/tmp; cd ~/proj && rm y", "HOME=/tmp; cd && cd proj && rm y", "read HOME; cd ~/proj && rm y", "HOME=/tmp; builtin cd $HOME/proj && rm y", "echo hi {HOME}>/dev/null; cd ~/proj && rm y"])("%s may run rm outside the project", (cmd) => {
		expect(verdict(cmd, [rmInProject])).not.toBe("allow rule");
	});

	test("a ~ target keeps the cwd when nothing before it can set HOME", () => {
		expect(verdict("echo hi; cd ~/proj && rm y", [rmInProject])).toBe("allow rule");
	});

	test("an inherited CDPATH makes a relative cd target unknown", () => {
		const inherited = { ...env, cdpath: true };
		expect(verdict("cd build && rm y", [rmInBuild], inherited)).not.toBe("allow rule");
		expect(verdict("cd ./build && rm y", [rmInBuild], inherited)).toBe("allow rule");
	});

	test("wrappers and nested shells run the program, not the function", () => {
		expect(of("ls() { rm -rf build; }; command ls", "ls").map((c) => c.via)).toEqual([["command"]]);
		expect(of("f() { ls; }; bash -c f", "f")).toHaveLength(1);
	});
});

describe("arithmetic, subscripts and declarations", () => {
	test.each([
		"declare 'a[$(touch p)]=1'; ls",
		"declare a[$(touch p)]=1; ls",
		"a[$(touch p)]=1; ls",
		"export 'a[$(touch p)]=1'; ls",
		"local 'a[$(touch p)]'; ls",
		"builtin declare 'a[$(touch p)]=1'; ls",
		"v='a[$(touch p)]=1'; declare \"$v\"; ls",
		"x='a[$(touch p)]'; (( x )); ls",
		"x='a[$(touch p)]'; let x; ls",
		"let 'a[$(touch p)]'; ls",
		"x='a[$(touch p)]'; [[ x -eq 1 ]]; ls",
		"[[ -v 'a[$(touch p)]' ]]; ls",
		"declare -i 'n=a[$(touch p)]'; ls",
		"x='a[$(touch p)]'; declare -i n; n=x; ls",
		"x='a[$(touch p)]'; for ((i=x;i<1;i++)); do ls; done",
		"x='a[$(touch p)]'; y=${z:x}; ls",
		"x='a[$(touch p)]'; y=$((x)); ls",
	])("%s may run a command from a subscript", (cmd) => {
		expect(verdict(cmd)).not.toStartWith("allow");
	});

	test.each(["x=$((a[$(rm -rf ~)])); ls", "echo ${x:-$(rm -rf ~)}", "a=($(rm -rf ~)); ls", "a[$(rm -rf ~)]=1", "echo ${a[$(rm -rf ~)]}"])(
		"hard-deny sees the command hidden in %s",
		(cmd) => {
			expect(verdict(cmd)).toBe("deny hard-deny");
		},
	);

	test.each(["(( 1 + 2 )); ls", "export FOO=1; ls", "declare -a arr; ls"])("%s stays allowed", (cmd) => {
		expect(verdict(cmd)).toBe("allow builtin");
	});

	test.each(["printf -v GIT_DIR x; export GIT_DIR; git status", "export GIT_DIR; git status", "declare -x GIT_DIR; git status"])(
		"%s may change what git reads",
		(cmd) => {
			expect(verdict(cmd)).not.toStartWith("allow");
		},
	);

	test.each([
		"HOME=/tmp; rm ~/proj/y",
		"HOME=/tmp; rm $HOME/proj/y",
		'read HOME; rm "$HOME/proj/y"',
		'HOME=/tmp; for f in ~/proj/a; do rm "$f"; done',
		'HOME=/tmp; for d in ~/proj; do cd "$d" && rm y; done',
	])("%s may remove outside the project", (cmd) => {
		expect(verdict(cmd, [rmInProject])).not.toBe("allow rule");
	});

	test.each([
		["echo hi; rm ~/proj/y", rmInProject],
		['for f in ~/proj/a; do rm "$f"; done', rmInProject],
		["f() { cd build && rm y; }; f", rmInBuild],
		["(x=$(ls)); cd build && rm y", rmInBuild],
		["x=$(ls); (cd build && rm y)", rmInBuild],
	])("%s keeps the rule", (cmd, rule) => {
		expect(verdict(cmd, [rule])).toBe("allow rule");
	});

	test.each(["(x=$(echo)); cd build && rm y", "x=$(echo); (cd build && rm y)"])(
		"%s keeps the cwd even when scratch policy asks about the unresolved assignment",
		(cmd) => {
			expect(of(cmd, "rm").map((c) => c.cwd)).toEqual([`${env.root}/build`]);
			expect(verdict(cmd, [rmInBuild])).toBe("ask fallback");
		},
	);

	test.each([
		"x=${ CDPATH=/tmp; }; cd build && rm y",
		"y=${| CDPATH=/tmp; }; cd build && rm y",
		"x=${ HOME=/tmp; }; cd ~/proj && rm y",
		"x=${ HOME=/tmp; }; rm ~/proj/y",
		"x=${ cd /tmp; }; rm y",
	])("%s runs its body in the current shell", (cmd) => {
		expect(verdict(cmd, [rmInProject, rmInBuild])).not.toStartWith("allow");
	});

	test("a current-shell substitution is walked for hard-deny", () => {
		expect(verdict("x=${ rm -rf ~; }")).toBe("deny hard-deny");
	});

	test("x=$(CDPATH=/tmp); cd build && rm y keeps the rule", () => {
		expect(verdict("x=$(CDPATH=/tmp); cd build && rm y", [rmInBuild])).toBe("allow rule");
	});

	test.each(["f() { CDPATH=/tmp; }; f; cd build && rm y", "x=$(echo); CDPATH=$x; cd build && rm y", "(CDPATH=/tmp; cd build && rm y)"])("%s may run rm outside build", (cmd) => {
		expect(verdict(cmd, [rmInBuild])).not.toBe("allow rule");
	});
});

describe("cwd as a set", () => {
	const dirs = (command: string, program: string) => of(command, program).map((c) => c.cwd);
	const rmInTmp = parseRule("rm *", env, { pathGlob: "/tmp/**" }).rule as Rule;

	test.each([
		["a cd that may fail leaves the old dir possible", "cd /tmp/x; rm y", [env.root, "/tmp/x"]],
		["a failing cd keeps the cwd", "cd /no/such/dir; rm y", [env.root, "/no/such/dir"]],
		["cd && a; b", "cd /tmp/x && ls | head; rm y", [env.root, "/tmp/x"]],
		["a || cd x; b", "test -d /tmp/x || cd /tmp/x; rm y", [env.root, "/tmp/x"]],
		["! cd x; b", "! cd /tmp/x; rm y", [env.root, "/tmp/x"]],
		["the last cd of a block may fail", "{ cd /tmp/a; cd /tmp/b; }; rm y", [env.root, "/tmp/a", "/tmp/b"]],
		["relative cds", "cd sub; cd lib; rm y", [env.root, `${env.root}/lib`, `${env.root}/sub`, `${env.root}/sub/lib`]],
		["set -e and either branch of an if", "set -e; if test -d x; then cd /tmp/a; else cd /tmp/b; fi; rm y", ["/tmp/a", "/tmp/b"]],
		["a subshell cd never moves the shell", "(cd /tmp/x); rm y", [env.root]],
	])("%s: %s", (_w, cmd, want) => {
		expect(dirs(cmd, "rm")).toEqual(want);
	});

	test.each([
		["cd - goes to a dir the walker does not know", "cd /tmp/x; cd -; rm y"],
		["one unknown member makes the set unknown", "cd $D; cd /tmp/x; rm y"],
		["a cd in an if without set -e", "if test -d x; then cd /tmp/a; fi; rm y"],
		["a cd in a loop", "for d in a b; do cd /tmp/$d; done; rm y"],
	])("%s: %s", (_w, cmd) => {
		expect(dirs(cmd, "rm")).toEqual([null]);
	});

	test("a rule must cover the command in every dir it may run in", () => {
		expect(verdict("cd /tmp/x; rm y", [rmInTmp])).not.toStartWith("allow");
		expect(verdict("cd /tmp/x && ls | head; rm y", [rmInTmp])).not.toStartWith("allow");
		expect(verdict("cd /tmp/x; rm y", [rmInTmp, rmInProject])).toBe("allow rule");
		expect(verdict("cd /tmp/x && ls | head; rm y", [rmInTmp, rmInProject])).toBe("allow rule");
	});

	test("a read is read-only only when it is read-only from every dir", () => {
		expect(verdict("cd /tmp/x && ls | head; grep -n foo src/a.rs")).toBe("allow builtin");
		expect(verdict("cd ~/.ssh; cat config")).not.toStartWith("allow");
	});

	test("a relative redirect under several dirs is unknown; an absolute one is not", () => {
		expect(p("cd /tmp/x; echo hi > out").ok).toBe(false);
		expect(verdict("cd sub; cat < ../../.ssh/id_ed25519")).not.toStartWith("allow");
		expect(p("cd /tmp/x; echo hi > /tmp/out").ok).toBe(true);
		expect(of("cd /tmp/x; echo hi > /tmp/out", "echo")[0].redirects[0].target).toBe("/tmp/out");
	});

	test("$PWD is known only for one dir", () => {
		expect(of("cd /tmp/x; ls $PWD", "ls")[0].args).toEqual([expect.stringContaining("dyn")]);
	});

	test("ssh in a string is still caught when the ssh command runs in two dirs", () => {
		expect(verdict("cd /tmp/x; ssh host 'ssh other rm -rf /'")).not.toStartWith("allow");
	});
});
