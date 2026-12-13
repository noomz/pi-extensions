import "./git-config.ts";
import { afterAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { gitPreflight } from "../src/box/git-preflight.ts";
import type { Env } from "../src/effects.ts";
import { parseCommand } from "../src/parse.ts";

const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "box-git-preflight-")));
afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
const home = path.join(top, "home");
fs.mkdirSync(home);
const r = path.join(top, "r");
const g = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", ...args], { cwd: r, encoding: "utf8" }).trim();
const put = (rel: string, text: string) => {
	fs.mkdirSync(path.dirname(path.join(r, rel)), { recursive: true });
	fs.writeFileSync(path.join(r, rel), text);
};
fs.mkdirSync(r);
g("init", "-q", "-b", "main", ".");
put("package.json", "{}\n");
put("src/a.ts", "a\n");
put("tsconfig.json", "{}\n");
put("a.txt", "a\n");
put(".gitattributes", "* filter=x\n");
g("add", "-A");
g("commit", "-qm", "base");
const branch = (name: string, change: () => void, from = "main") => {
	g("checkout", "-q", "-b", name, from);
	change();
	g("add", "-A");
	g("commit", "-qm", name);
	g("checkout", "-q", "main");
};
branch("pkg", () => put("package.json", '{"x":1}\n'));
branch("src", () => put("src/a.ts", "b\n"));
branch("ren", () => g("mv", "tsconfig.json", "old-config.txt"));
branch("edit", () => put("a.txt", "b\n"));
// Ours side renames a.txt to a protected name; merging "edit" (which changes a.txt) would write Makefile.
branch("ours", () => g("mv", "a.txt", "Makefile"));
branch("two", () => {
	put("a/b/package.json", "{}\n");
	put("tsconfig.json", '{"x":1}\n');
});
const srcSha = g("rev-parse", "src");
const wt = path.join(top, "wt");
const wt2 = path.join(top, "wt2");
g("worktree", "add", "-q", "-b", "wtb", wt, "main");
g("worktree", "add", "-q", wt2, "ours");
// A clean filter that must never run: the preflight reads objects only.
const marker = path.join(top, "filter-ran");
g("config", "filter.x.clean", `touch ${marker}`);
g("config", "filter.x.smudge", `touch ${marker}`);
// review 25: diff-tree reads the index, which starts the fsmonitor hook unless it is turned off.
g("config", "core.fsmonitor", `touch ${marker}; false`);

const env: Env = { root: top, home, cdpath: false };
const check = (command: string, cwd = r, inflight = 0) => gitPreflight(parseCommand(command, cwd, env).commands, env, { inflight });
const ok = async (command: string, cwd = r, inflight = 0) => (await check(command, cwd, inflight)).ok;
const why = async (command: string, cwd = r) => {
	const res = await check(command, cwd);
	return res.ok ? "" : res.why;
};

describe("gitPreflight", () => {
	test("a merge that changes a protected file gets the card, naming it", async () => {
		expect(await why("git merge pkg")).toBe("it would change package.json (protected); git would stop halfway in the sandbox");
		expect(await ok("git merge --no-edit pkg")).toBe(false);
		expect(await ok("git merge -m msg pkg")).toBe(false);
	});
	test("a merge of ordinary files is boxed", async () => {
		expect(await ok("git merge src")).toBe(true);
		expect(await ok("git merge --no-ff --no-edit -m 'a msg' src")).toBe(true);
		expect(await ok(`git merge ${srcSha}`)).toBe(true);
	});
	test("git -C from a folder of repos runs the preflight in that repo", async () => {
		expect(await why("git -C r merge pkg", top)).toContain("package.json");
		expect(await ok("git -C r merge src", top)).toBe(true);
		expect(await why("cd r && git merge pkg", top)).toContain("package.json");
	});
	test("every git command of a compound is checked", async () => {
		expect(await why("cd r && git merge pkg && npm test", top)).toContain("package.json");
		expect(await ok("cd r && git merge src && npm test", top)).toBe(true);
		expect(await why("cd r && git status && git merge src", top)).toContain("may change what it writes");
	});
	test("an earlier command that may change refs or the tree, or another call in flight, gets the card", async () => {
		expect(await why("git fetch && git merge src")).toContain("may change what it writes");
		expect(await ok("cd r && git fetch && git merge pkg && npm test", top)).toBe(false);
		expect(await ok("git merge src", r, 1)).toBe(false);
	});
	test("checkout and switch", async () => {
		expect(await why("git checkout pkg")).toContain("package.json");
		expect(await ok("git switch pkg")).toBe(false);
		expect(await ok("git checkout src")).toBe(true);
		expect(await ok("git checkout -b new")).toBe(true);
		expect(await ok("git switch -c new")).toBe(true);
		expect(await why("git checkout -b new pkg")).toContain("package.json");
		expect(await ok("git checkout pkg -- src/a.ts")).toBe(false);
		expect(await ok("git checkout -")).toBe(false);
	});
	test("commands whose writes cannot be listed get the card", async () => {
		expect(await why("git rebase main")).toBe("git rebase may change files that cannot be listed before it runs");
		for (const c of ["git reset --hard pkg", "git cherry-pick " + srcSha, "git stash pop", "git stash", "git restore x", "git pull", "git merge --abort", "git merge -X theirs src", "git worktree add ../x"]) {
			expect({ c, ok: await ok(c) }).toEqual({ c, ok: false });
		}
	});
	test("an unknown ref, several revs or an alias gets the card", async () => {
		expect(await why("git merge upstrem/main")).toContain("could not list");
		expect(await ok("git merge pkg src")).toBe(false);
		expect(await ok("git -c alias.m=merge m pkg")).toBe(false);
		expect(await ok("git frobnicate")).toBe(false);
	});
	test("a rename of a protected file is caught on either side", async () => {
		expect(await why("git merge ren")).toContain("tsconfig.json");
		expect(await why("cd wt2 && git merge edit", top)).toContain("Makefile");
	});
	test("a linked worktree uses its own HEAD", async () => {
		expect(await why("cd wt && git merge pkg", top)).toContain("package.json");
		expect(await ok("cd wt && git merge src", top)).toBe(true);
	});
	test("other commands are boxed as today", async () => {
		for (const c of ["git status", "ls", "git reset HEAD", "git add -A", "git commit -m x", "git stash list", "git log --oneline"]) {
			expect({ c, ok: await ok(c) }).toEqual({ c, ok: true });
		}
	});
	test("protected names are listed shallowest first", async () => {
		expect(await why("git merge two")).toStartWith("it would change tsconfig.json, a/b/package.json (protected)");
	});
	test("autostash, or FETCH_HEAD that may hold several heads, gets the card", async () => {
		g("config", "merge.autostash", "true");
		try {
			expect(await why("git merge src")).toContain("autostash");
		} finally {
			g("config", "--unset", "merge.autostash");
		}
		expect(await why("git merge FETCH_HEAD")).toContain("several heads");
	});
	test("a GIT_* variable set in the call, or submodule.recurse, gets the card (review 26)", async () => {
		expect(await why("GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=merge.autostash GIT_CONFIG_VALUE_0=true git merge src")).toContain("wrapper or variable");
		expect(await ok("export GIT_CONFIG_PARAMETERS=\"'merge.autostash=true'\"; git merge src")).toBe(false);
		expect(await why("env GIT_DIR=elsewhere git checkout src")).toContain("wrapper or variable");
		g("config", "submodule.recurse", "true");
		try {
			expect(await why("git merge src")).toContain("submodule");
			expect(await why("git checkout src")).toContain("submodule");
		} finally {
			g("config", "--unset", "submodule.recurse");
		}
	});
	test("a merge is listed only when the call before it is plain (review 27)", async () => {
		for (const c of [
			"env -S 'GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=merge.autostash GIT_CONFIG_VALUE_0=true' git merge src",
			"set -a; read -r GIT_CONFIG_PARAMETERS <<'EOF'\n'merge.autostash=true'\nEOF\ngit merge src",
			"set -a; : \"${GIT_CONFIG_PARAMETERS:='merge.autostash=true'}\"; git merge src",
			"HOME=/tmp/h git merge src",
			"export XDG_CONFIG_HOME=/tmp/x; git merge src",
			"cp .git/refs/heads/pkg .git/refs/heads/src && git merge src",
			"LC_ALL=C git merge src",
		]) {
			expect({ c, ok: await ok(c) }).toEqual({ c, ok: false });
		}
		expect(await ok("cd r && git merge src", top)).toBe(true);
	});
	test("the preflight runs no filter or fsmonitor hook", async () => {
		await check("git merge src");
		await check("git checkout pkg");
		expect(fs.existsSync(marker)).toBe(false);
	});
});
