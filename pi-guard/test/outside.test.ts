import { describe, expect, test } from "bun:test";
import { analyse } from "../src/decide.ts";
import { TraceMonitor } from "../src/monitor.ts";

const env = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
const verdict = (command: string) => {
	const a = analyse({ tool: "bash", input: { command } }, { env, cwd: env.root, rules: [], monitor: new TraceMonitor(env) });
	const d = a.final ?? a.pending;
	return `${d?.decision} ${d?.stage}`;
};

describe("read-only commands outside the project", () => {
	test.each([
		"ls -la /tmp/clipass-prototype-check",
		"ls -1 '/System/Library/ColorSync/Profiles'",
		"find /tmp/x -maxdepth 2 -name '*.js'",
		"cat /etc/hosts",
		"cd /tmp/build && tail -20 out.log",
		"rg -n foo /opt/src",
		"grep -n foo /tmp/a.log",
		"ls ~/Downloads",
		"wc -l ../other/README.md",
		"cd /tmp/x; cat a.log",
	])("pass: %s", (cmd) => expect(verdict(cmd)).toBe("allow builtin"));

	test.each([
		["dot-dir", "cat ~/.config/gh/hosts.yml"],
		["shell history", "tail ~/.zsh_history"],
		["dot-dir in an absolute path", "ls /tmp/x/.git/objects"],
		["~/Library", "ls ~/Library/Messages"],
		["process environment", "cat /proc/self/environ"],
		["secret", "cat /tmp/id_ed25519"],
		["recursive grep", "grep -r token /tmp"],
		["recursive grep, clustered", "grep -rn token ~/Downloads"],
		["recursive diff", "diff -r /tmp/a /tmp/b"],
		["rg into hidden files", "rg --hidden token /tmp"],
		["rg -uu", "rg -uu token /tmp"],
		["unknown cwd", "cd $D; cat a.log"],
		["a secret from one of the dirs", "cd ~/.ssh; cat config"],
		["dynamic path", "cat $F"],
		["write outside", "sort -o /tmp/out /tmp/in"],
		["not a read-only program", "rm /tmp/x"],
	])("asks: %s", (_why, cmd) => expect(verdict(cmd)).not.toBe("allow builtin"));

	test("inside the project, dot paths stay read-only as before", () => {
		expect(verdict("cat .github/workflows/ci.yml")).toBe("allow builtin");
		expect(verdict("grep -r foo src")).toBe("allow builtin");
	});
});
