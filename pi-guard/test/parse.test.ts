import { describe, expect, test } from "bun:test";
import { DYN, parseCommand } from "../src/parse.ts";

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
