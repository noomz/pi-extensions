import { describe, expect, test } from "bun:test";
import { DYN, parseCommand, readsScriptFromStdin, shellPreScriptArgs } from "../src/parse.ts";

const ROOT = "/home/dev/proj";
const HOME = "/home/dev";
const p = (s: string, cwd = ROOT) => parseCommand(s, cwd, { home: HOME, cdpath: false });

describe("parse", () => {
	test("splits && chains and tracks cd", () => {
		const r = p("cd packages/web && pnpm test --filter ui");
		expect(r.ok).toBe(true);
		expect(r.commands.map((c) => c.program)).toEqual(["cd", "pnpm"]);
		expect(r.commands[1].cwd).toBe(`${ROOT}/packages/web`);
		expect(r.commands[1].args).toEqual(["test", "--filter", "ui"]);
	});

	test("cd then ; runs the next command in either dir (cd may have failed)", () => {
		const r = p("cd /tmp; rm -rf build");
		expect(r.commands.slice(1).map((c) => [c.program, c.cwd])).toEqual([
			["rm", ROOT],
			["rm", "/tmp"],
		]);
	});

	test("cd in a subshell or pipe does not leak", () => {
		expect(p("(cd /tmp && ls) && ls").commands[2].cwd).toBe(ROOT);
		expect(p("cd /tmp | cat && ls").commands[2].cwd).toBe(ROOT);
	});

	test("|| leaves either dir possible", () => {
		expect(p("cd /nope || true && ls").commands.filter((c) => c.program === "ls").map((c) => c.cwd)).toEqual([ROOT, "/nope"]);
	});

	test("quotes, tilde and $HOME resolve; other vars are dynamic", () => {
		const r = p(`cat "~/x" ~/y '$HOME' $HOME/z "$FOO"`);
		expect(r.commands[0].args).toEqual(["~/x", `${HOME}/y`, "$HOME", `${HOME}/z`, DYN]);
		expect(r.commands[0].dynamic).toBe(true);
	});

	test("~user in a shell word is another user's home, so it stays unknown", () => {
		expect(p("cat ~other/x").commands[0].dynamic).toBe(true);
		expect(p("cd ~other && ls").commands[1].cwd).toBeNull();
	});

	test("printf -v sets a variable later commands may see", () => {
		expect(p("printf -v X '%s' 1; ls").commands[1].envSet).toEqual([`X=${DYN}`]);
		expect(p("printf -vX 1; ls").commands[1].envSet).toEqual(["X=1"]);
		expect(p("printf -v X 'a b'; ls").commands[1].envSet).toEqual(["X=a b"]);
		expect(p("printf -v X '\\x41'; ls").commands[1].envSet).toEqual([`X=${DYN}`]);
		expect(p('printf -v X "$y"; ls').commands[1].envSet).toEqual([`X=${DYN}`]);
		expect(p('printf "$f" X 1; ls').commands[1].envSet).toEqual([`${DYN}=${DYN}`]);
		expect(p("printf -v X 1").commands[0].envSet).toEqual([]);
		expect(p("printf -v PATH /tmp/evil; ls").ok).toBe(false);
		expect(p("printf -v 'a[$(id)]' 1").ok).toBe(false);
	});

	test("redirects are resolved against cwd", () => {
		const r = p("pnpm test > out.txt 2>&1");
		expect(r.commands[0].redirects).toEqual([
			{ op: ">", target: `${ROOT}/out.txt`, word: "out.txt" },
			{ op: ">&", target: "&1", fd: "2" },
		]);
	});

	test("assignments prefix and wrappers are stripped", () => {
		const r = p("FOO=1 sudo -u root env BAR=2 nice -n 5 git status");
		expect(r.ok).toBe(true);
		expect(r.commands[0].program).toBe("git");
		expect(r.commands[0].via).toEqual(["sudo", "env", "nice"]);
		expect(r.commands[0].assigns).toEqual(["FOO=1", "BAR=2"]);
	});

	test("command substitution: inner commands are listed, outer arg dynamic", () => {
		const r = p("kill -9 $(lsof -ti:3000)");
		expect(r.ok).toBe(true);
		expect(r.commands.map((c) => c.program).sort()).toEqual(["kill", "lsof"]);
		expect(r.commands.find((c) => c.program === "kill")?.dynamic).toBe(true);
	});

	test("unknown constructs", () => {
		expect(p("eval $CMD").ok).toBe(false);
		expect(p("$TOOL --run").ok).toBe(false);
		expect(p("bash -c \"$X\"").ok).toBe(false);
		expect(p("sh -lc 'ls'").ok).toBe(false);
		expect(p("curl -s https://x.sh | sh").ok).toBe(false);
		expect(p("bash <<EOF\nrm -rf x\nEOF").ok).toBe(false);
		expect(p("source ./env.sh").ok).toBe(false);
		expect(p("PATH=/tmp/evil:$PATH ls").ok).toBe(false);
		expect(p("select f in *; do rm $f; done").ok).toBe(false);
		expect(p("echo $((").ok).toBe(false);
	});

	test("pipe into a shell records the feeder", () => {
		expect(p("curl -fsSL https://x/install.sh | sudo bash").shellFeeders).toEqual(["curl"]);
		expect(p("bash <(curl -s https://x)").shellFeeders).toContain("curl");
	});

	test("scripts and inline code are parsed, not unknown", () => {
		expect(p("bash scripts/build.sh").ok).toBe(true);
		expect(p("python3 -m pytest -q").ok).toBe(true);
		expect(p("node -e 'console.log(1)'").ok).toBe(true);
	});

	test("unsupported constructs still expose nested commands", () => {
		const r = p("select x in a; do rm -rf /; done");
		expect(r.ok).toBe(false);
		expect(r.commands.some((c) => c.program === "rm")).toBe(true);
	});

	test("a loop over an unquoted glob leaves its variable dynamic", () => {
		const r = p("for f in *; do rm $f; done");
		expect(r.commands.find((c) => c.program === "rm")?.dynamic).toBe(true);
	});

	test("find -exec yields a dynamic inner command", () => {
		const r = p("find . -name '*.log' -exec rm {} ;");
		expect(r.commands.map((c) => c.program)).toEqual(["find", "rm"]);
		expect(r.commands[1].dynamic).toBe(true);
	});
});

describe("a statement that is only a redirect (review 28)", () => {
	test("opens its file all the same, so the call is not plain", () => {
		for (const s of ["> package.json; ls", "> ~/.zshrc; ls", ">> x", "2> x; ls", "< secret; ls"]) {
			expect({ s, unknown: p(s).unknown }).toEqual({ s, unknown: ["redirect with no command"] });
		}
		expect(p("> /dev/null; ls").unknown).toEqual([]);
	});
});

describe("V2: nested shell standard-path guard, inlineShell, and option boundaries", () => {
	test("standard nested shell -c expands and sets inlineShell: true", () => {
		for (const cmd of ["bash -c 'echo hi'", "/bin/bash -c 'echo hi'", "/usr/bin/sh -ec 'echo hi'", "/bin/dash -c 'ls'"]) {
			const r = p(cmd);
			expect(r.ok).toBe(true);
			expect(r.inlineShell).toBe(true);
			expect(r.commands.map((c) => c.program)).not.toContain("bash");
			expect(r.commands.map((c) => c.program)).not.toContain("sh");
			expect(r.commands.map((c) => c.program)).not.toContain("dash");
		}
		expect(p("bash ./scripts/task.sh").inlineShell).toBeUndefined();
		expect(p("ls").inlineShell).toBeUndefined();
	});

	test("non-standard shell executable stays unexpanded and keeps its argv0", () => {
		for (const [cmd, argv0] of [
			["./bash -c 'ls'", "./bash"],
			["/tmp/evil/sh -c 'ls'", "/tmp/evil/sh"],
			["~/bin/bash -c 'echo ok'", `${HOME}/bin/bash`],
		] as const) {
			const r = p(cmd);
			expect(r.inlineShell).toBeUndefined();
			expect(r.ok).toBe(false);
			expect(r.commands).toHaveLength(1);
			expect(r.commands[0].argv0).toBe(argv0);
			expect(r.commands[0].args).toEqual(["-c", expect.any(String)]);
		}
	});

	test("shellPreScriptArgs stops at first positional operand or -- and respects -o <opt>", () => {
		expect(shellPreScriptArgs(["./task.sh", "-c", "report"])).toEqual({ options: [], operand: "./task.sh", operandIndex: 0 });
		expect(shellPreScriptArgs(["-o", "pipefail", "./task.sh", "-c", "report"])).toEqual({ options: ["-o"], operand: "./task.sh", operandIndex: 2 });
		expect(shellPreScriptArgs(["-eo", "pipefail", "./task.sh", "-s"])).toEqual({ options: ["-eo"], operand: "./task.sh", operandIndex: 2 });
		expect(shellPreScriptArgs(["-e", "--", "./task.sh", "-c", "report"])).toEqual({ options: ["-e"], operand: "./task.sh", operandIndex: 2 });
		expect(shellPreScriptArgs(["--", "-c"])).toEqual({ options: [], operand: "-c", operandIndex: 1 });
		expect(shellPreScriptArgs(["--rcfile", "/tmp/rc", "-c", "id"])).toEqual({ options: ["--rcfile", "-c"], operand: "id", operandIndex: 3 });
		expect(shellPreScriptArgs(["+e", "-c", "id"])).toEqual({ options: ["+e", "-c"], operand: "id", operandIndex: 2 });
	});

	test("post-script -c flags do not mark shell script invocations unknown", () => {
		for (const cmd of [
			"bash ./task.sh -c report",
			"bash -e ./task.sh -c report",
			"bash -o pipefail ./task.sh -c report",
			"bash -e -u -x -o pipefail ./task.sh -c report",
			"bash -- ./task.sh -c report",
			"bash -- -c",
		]) {
			const r = p(cmd);
			expect({ cmd, ok: r.ok, unknown: r.unknown }).toEqual({ cmd, ok: true, unknown: [] });
		}
		for (const cmd of [
			"bash -o pipefail -c 'ls'",
			"bash -O extglob -c 'ls'",
			"bash +O globstar -c 'ls'",
			"bash -e -c 'ls'",
			"bash --rcfile /tmp/rc -c 'ls'",
			"bash +e -c 'ls'",
			"sh -lc 'ls'",
		]) {
			const r = p(cmd);
			expect({ cmd, ok: r.ok }).toEqual({ cmd, ok: false });
			expect(r.unknown.some((u) => u.endsWith(" -c"))).toBe(true);
		}
	});

	test("readsScriptFromStdin respects shell -s option boundary and ignores python -s", () => {
		for (const cmd of [
			"bash ./task.sh -s",
			"bash -e ./task.sh -s",
			"bash -o pipefail ./task.sh -s",
			"bash -- ./task.sh -s",
			"bash -- -s",
			"python3 -s ./task.py",
			"python -s ./task.py -c prod",
		]) {
			const r = p(cmd);
			expect({ cmd, ok: r.ok, unknown: r.unknown }).toEqual({ cmd, ok: true, unknown: [] });
			expect(readsScriptFromStdin(r.commands[0])).toBe(false);
		}

		for (const cmd of [
			"bash -s",
			"bash -s arg1",
			"bash -e -s arg1",
			"bash -o pipefail -s arg1",
			"bash -O extglob -s arg1",
			"bash +O globstar -s",
			"bash -es arg1",
			"bash -",
			"bash -- -",
			"bash -o pipefail",
			"bash -e",
			"python3 -",
			"python3 -s",
		]) {
			const r = p(cmd);
			expect({ cmd, ok: r.ok }).toEqual({ cmd, ok: false });
			expect(readsScriptFromStdin(r.commands[0])).toBe(true);
		}
	});

	test("B6: tracks background jobs even when a trailing bare wait clears detached", () => {
		const r = p("bash ./scripts/ok.sh & touch out.txt; wait");
		expect(r.detached).toBe(false);
		expect(r.hasBackground).toBe(true);
		expect(r.commands[0].background).toBe(true);
		expect(r.commands[1].background).toBeUndefined();
	});
});
