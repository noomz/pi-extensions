import { afterAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { analyse, decidePaused } from "../src/decide.ts";
import { buildRichState } from "../src/context.ts";
import { type Env, liveRoots, pathDirsOf, worktreesOf } from "../src/effects.ts";
import { observationOf, TraceMonitor } from "../src/monitor.ts";

/** A home under /tmp, so only $TMPDIR is scratch: the project and its sibling worktree sit outside scratch. */
const B = fs.realpathSync(fs.mkdtempSync("/tmp/pi-guard-roots-"));
const HOME = `${B}/home`;
const P = `${HOME}/work/proj`;
const SIB = `${HOME}/work/proj-wt`;
const OTHER = `${HOME}/work/other`;
const OTHER_WT = `${HOME}/work/other-wt`;
/** A worktree whose links git writes as relative paths. */
const REL = `${HOME}/work/proj-rel`;
/** Worktrees in a scratch dir, of the project and of another repo. */
const S = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-roots-"));
const WT = `${S}/wt`;
const OTHER_TMP = `${S}/other`;
/** A dir in $TMPDIR itself that does not exist yet, spelled /var/folders as os.tmpdir() spells it. */
const FRESH = `${os.tmpdir()}/pi-guard-roots-fresh-${path.basename(S)}`;

const git = (cwd: string, ...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", ...args], { cwd, stdio: "ignore" });
for (const repo of [P, OTHER]) {
	fs.mkdirSync(repo, { recursive: true });
	git(repo, "init", "-q");
	fs.writeFileSync(`${repo}/a.txt`, "a");
	git(repo, "add", ".");
	git(repo, "commit", "-qm", "init");
}
git(P, "worktree", "add", "-q", SIB);
git(P, "worktree", "add", "-q", WT);
git(P, "worktree", "add", "-q", "--relative-paths", REL);
git(OTHER, "worktree", "add", "-q", OTHER_WT);
git(P, "branch", "feat-x");
git(P, "tag", "v1");
const SHA = execFileSync("git", ["rev-parse", "HEAD"], { cwd: P, encoding: "utf8" }).trim();
git(OTHER, "worktree", "add", "-q", OTHER_TMP);
afterAll(() => {
	for (const d of [B, S, FRESH]) fs.rmSync(d, { recursive: true, force: true });
});

const envOf = (extra: Partial<Env> = {}): Env => ({ root: P, home: HOME, written: new Set(), worktrees: worktreesOf(P), ...extra });
const judge = (tool: string, input: Record<string, unknown>, e = envOf(), cwd = P) => {
	const a = analyse({ tool, input }, { env: e, cwd, rules: [], monitor: new TraceMonitor(e) });
	return (a.final ?? a.pending)!;
};
const bash = (command: string, e = envOf()) => judge("bash", { command }, e);
const verdict = (command: string, e = envOf()) => {
	const d = bash(command, e);
	return `${d.decision} ${d.stage}`;
};

describe("the project's own worktrees count as the project", () => {
	test("an edit in a sibling worktree may go to Jev; one in another repo's worktree may not", () => {
		expect(judge("edit", { path: `${SIB}/a.txt`, edits: [] }).envelope).toBe(true);
		expect(judge("edit", { path: `${OTHER_WT}/a.txt`, edits: [] }).envelopeReason).toBe("file outside the project");
	});

	test("a worktree with relative links counts too", () => {
		expect(judge("edit", { path: `${REL}/a.txt`, edits: [] }).envelope).toBe(true);
	});

	test("a write into a worktree is not a write outside the project", () => {
		expect(bash(`cd ${SIB} && make > build.log`).envelope).toBe(true);
		expect(bash(`cd ${OTHER_WT} && make > build.log`).envelopeReason).toContain("write-outside");
	});

	test("with scratch tainted, git status in our worktree under scratch runs; in another repo's it asks", () => {
		expect(verdict(`git -C ${WT} status`, envOf({ scratchTainted: true }))).toBe("allow builtin");
		expect(verdict(`git -C ${OTHER_TMP} status`, envOf({ scratchTainted: true }))).toBe("ask fallback");
	});

	test("with scratch tainted, a build in our worktree under scratch may go to Jev", () => {
		expect(bash(`cd ${WT} && make`, envOf({ scratchTainted: true })).envelope).toBe(true);
		expect(bash(`cd ${OTHER_TMP} && make`, envOf({ scratchTainted: true })).envelopeReason).toContain("scratch");
	});

	test("a worktree holding a file the session wrote as scratch is scratch again", () => {
		const e = envOf({ scratchTainted: true, written: new Set([`${fs.realpathSync(WT)}/run.sh`]) });
		expect(bash(`cd ${WT} && bash run.sh`, e).envelopeReason).toContain("scratch");
	});

	test("a root whose git dir changed after load is no longer a root", () => {
		const e = envOf();
		expect(judge("edit", { path: `${SIB}/a.txt`, edits: [] }, e).envelope).toBe(true);
		const gitfile = `${SIB}/.git`;
		const before = fs.readFileSync(gitfile, "utf8");
		const admin = fs.readdirSync(`${OTHER}/.git/worktrees`)[0];
		fs.writeFileSync(gitfile, `gitdir: ${OTHER}/.git/worktrees/${admin}\n`);
		try {
			expect(judge("edit", { path: `${SIB}/a.txt`, edits: [] }, e).envelopeReason).toBe("file outside the project");
		} finally {
			fs.writeFileSync(gitfile, before);
		}
	});

	test("from a linked worktree, the main checkout counts too", () => {
		const e: Env = { root: SIB, home: HOME, written: new Set(), worktrees: worktreesOf(SIB) };
		expect(judge("edit", { path: `${P}/a.txt`, edits: [] }, e, SIB).envelope).toBe(true);
		expect(judge("edit", { path: `${OTHER}/a.txt`, edits: [] }, e, SIB).envelopeReason).toBe("file outside the project");
	});

	test("a worktree added during the session counts once the call has run", () => {
		const e: Env = { root: P, home: HOME, written: new Set(), worktrees: [] };
		const mon = new TraceMonitor(e);
		const dir = `${HOME}/work/proj-late`;
		const edit = () => analyse({ tool: "edit", input: { path: `${dir}/a.txt`, edits: [] } }, { env: e, cwd: P, rules: [], monitor: mon }).pending?.envelope;
		expect(edit()).toBe(false);
		git(P, "worktree", "add", "-q", dir);
		mon.noteWrote("1", observationOf("bash", { command: `git worktree add ${dir}` }, P, HOME));
		expect(edit()).toBe(true);
	});
});

describe("git worktree add", () => {
	test("runs with no card into a new dir in a scratch dir or beside the project", () => {
		expect(verdict(`git worktree add ${FRESH} HEAD`)).toBe("allow builtin");
		expect(verdict(`git worktree add -b feat ../proj-feat`)).toBe("allow builtin");
		expect(verdict(`git worktree add ../n`)).toBe("allow builtin");
		expect(verdict(`git worktree add --detach ${FRESH}`, envOf({ scratchTainted: true }))).toBe("allow builtin");
	});

	test("asks anywhere else, for an existing dir, or with other options", () => {
		expect(verdict(`git worktree add ${HOME}/x`)).toBe("ask fallback");
		expect(verdict(`git worktree add ~/x`)).toBe("ask fallback");
		expect(verdict(`git worktree add ${HOME}/work/deeper/x`)).toBe("ask fallback");
		expect(verdict(`git worktree add ${S} HEAD`)).toBe("ask fallback");
		expect(verdict(`git worktree add -f ${FRESH}`)).toBe("ask fallback");
		expect(verdict(`git -C ${P} worktree add ${FRESH}`)).toBe("ask fallback");
		expect(verdict(`git worktree add ${FRESH}/.git`)).toBe("ask fallback");
	});

	test("asks for a commit other than HEAD or a local branch", () => {
		expect(verdict(`git worktree add ../n1 HEAD`)).toBe("allow builtin");
		expect(verdict(`git worktree add ../n2 feat-x`)).toBe("allow builtin");
		for (const commit of ["FETCH_HEAD", "origin/main", "v1", SHA, "no-such-branch", "feat-x~1"]) expect(verdict(`git worktree add ../n4 ${commit}`)).toBe("ask fallback");
	});

	test("asks when the new dir sits in a config dir, a dot dir or ~/Library", () => {
		for (const [project, target] of [
			[`${HOME}/.config/nvim`, "../git"],
			[`${HOME}/.claude/skills/s`, "../evil"],
			[`${HOME}/Library/Application Support/x`, "../y"],
		]) {
			fs.mkdirSync(project, { recursive: true });
			const e: Env = { root: project, home: HOME, written: new Set(), worktrees: [] };
			const d = judge("bash", { command: `git worktree add ${target}` }, e, project);
			expect(`${d.decision} ${d.stage}`).toBe("ask fallback");
		}
	});

	test("a script in the new worktree still asks: it is not a root before it exists", () => {
		expect(verdict(`git worktree add ${FRESH} HEAD && bash ${FRESH}/s.sh`)).toBe("ask fallback");
	});

	test("remove, forced or not, shows the card", () => {
		expect(verdict(`git worktree remove --force ${SIB}`)).toBe("ask fallback");
		expect(verdict(`git worktree remove ${SIB}`)).toBe("ask fallback");
	});

	test("with the guard off, adding a worktree in home still goes through the normal pipeline", () => {
		const e = { root: "/home/dev/proj", home: "/home/dev" };
		const d = decidePaused({ tool: "bash", input: { command: "git worktree add ~/x" } }, { env: e, cwd: e.root, rules: [], monitor: new TraceMonitor(e) });
		expect(d?.decision).not.toBe("allow");
	});
});

describe("$PATH dirs are never project roots", () => {
	test("git worktree add asks for a target that is or holds a $PATH dir, even one not made yet", () => {
		expect(verdict(`git worktree add ../bin`)).toBe("allow builtin");
		expect(verdict(`git worktree add ../bin`, envOf({ pathDirs: [`${HOME}/work/bin`] }))).toBe("ask fallback");
		expect(verdict(`git worktree add ../bin`, envOf({ pathDirs: pathDirsOf(`${B.replace(/^\/private(?=\/)/, "")}/home/work/bin`, HOME) }))).toBe("ask fallback");
		expect(verdict(`git worktree add ../tools`, envOf({ pathDirs: [`${HOME}/work/tools/bin`] }))).toBe("ask fallback");
		expect(verdict(`git worktree add ../tools`, envOf({ pathDirs: [`${HOME}/work/bin`] }))).toBe("allow builtin");
	});

	test("a ~ entry on $PATH is home, as sh and bash read it; dot, empty, relative and repeated entries change nothing", () => {
		const dirs = (p: string, username?: string) => verdict(`git worktree add ../bin`, envOf({ pathDirs: pathDirsOf(p, HOME, username) }));
		expect(dirs("~tester/work/bin", "tester")).toBe("ask fallback");
		expect(dirs("~someone/work/bin", "tester")).toBe("allow builtin");
		expect(dirs("~/work/bin:/usr/bin")).toBe("ask fallback");
		expect(dirs(`~/work/bin:${HOME}/work/bin:~/work/bin/`)).toBe("ask fallback");
		expect(dirs(".::work/bin:bin:/usr/bin:/usr/bin")).toBe("allow builtin");
	});

	test("a worktree on $PATH is not the project", () => {
		const e = envOf({ pathDirs: pathDirsOf(`/usr/bin:${SIB}/:relative/bin`, HOME) });
		expect(judge("edit", { path: `${SIB}/a.txt`, edits: [] }, e).envelopeReason).toBe("file outside the project");
		expect(judge("edit", { path: `${WT}/a.txt`, edits: [] }, e).envelope).toBe(true);
	});
});

describe("Jev's context", () => {
	const state = (cwd: string) => {
		const e = envOf();
		e.roots = liveRoots(e);
		return buildRichState({ tool: "bash", action: "ls", cwd, env: e, userMessages: [] });
	};

	test("a cwd in the project's own worktree is in the project", () => {
		expect([state(`${P}/x`).cwd_relative_to_project, state(`${P}/x`).project_worktree]).toEqual(["x", undefined]);
		expect([state(SIB).cwd_relative_to_project, state(SIB).project_worktree]).toEqual([".", SIB]);
		expect(state(OTHER_WT).cwd_relative_to_project).toBe("outside project");
		expect(state(`${HOME}/work`).cwd_relative_to_project).toBe("outside project");
	});
});
