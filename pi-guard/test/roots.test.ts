import { afterAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { analyse, decide, decidePaused } from "../src/decide.ts";
import { buildRichState } from "../src/context.ts";
import { type Env, liveRoots, pathDirsOf, worktreesOf } from "../src/effects.ts";
import { readGitDiff } from "../src/git-review.ts";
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

const envOf = (extra: Partial<Env> = {}): Env => ({ root: P, home: HOME, cdpath: false, written: new Set(), worktrees: worktreesOf(P), ...extra });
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
	test("an ordinary file is covered in the project and its sibling worktree", () => {
		for (const root of [P, SIB]) {
			expect(judge("edit", { path: `${root}/a.txt`, edits: [] })).toMatchObject({ decision: "allow", stage: "builtin" });
			expect(judge("write", { path: `${root}/new/sub/file.ts`, content: "text" })).toMatchObject({ decision: "allow", stage: "builtin" });
			expect(judge("edit", { path: `${root}/package.json` })).toMatchObject({ decision: "ask", envelope: true });
			expect(judge("edit", { path: `${root}/.env` })).toMatchObject({ decision: "ask", envelope: false });
			expect(judge("write", { path: `${root}/.pi/pi-guard.json` })).toMatchObject({ decision: "deny", stage: "hard-deny" });
		}
		expect(judge("edit", { path: `${OTHER_WT}/a.txt`, edits: [] }).envelopeReason).toBe("file outside the project");
	});

	test("a secret read or third-party result sends ordinary project edits and writes back to Jev", async () => {
		const e = envOf();
		for (const source of ["secret", "third-party"]) {
			const monitor = new TraceMonitor(e);
			if (source === "secret") monitor.observe({ tool: "read", path: `${P}/.env` });
			else monitor.noteUntrusted("web_search", "reference");
			for (const tool of ["edit", "write"]) {
				const input = { path: `${SIB}/a.txt`, edits: [{ oldText: "a", newText: "updated" }], content: "updated" };
				const d = await decide({ tool, input }, {
					env: e, cwd: P, rules: [{ effect: "allow", tool: "*" }], monitor,
					readFile: (p) => fs.readFileSync(p, "utf8"),
					classify: async () => ({ stopReason: "stop", answers: { decision: { type: "choice", probabilities: { deny: 1 } } } }),
				});
				expect(d).toMatchObject({ decision: "deny", stage: "jev", envelope: true });
				expect(d.state?.diff).toContain("-a\n+updated");
			}
		}
	});

	test("project coverage checks the physical file as well as the given name", () => {
		fs.writeFileSync(`${P}/Makefile`, "");
		fs.symlinkSync("Makefile", `${P}/alias.txt`);
		fs.symlinkSync("a.txt", `${P}/Cargo.toml`);
		fs.symlinkSync(OTHER, `${P}/outside`);
		fs.linkSync(`${OTHER}/a.txt`, `${P}/linked.txt`);
		fs.symlinkSync("absent.txt", `${P}/dangling.txt`);
		fs.writeFileSync(`${P}/.env`, "");
		fs.symlinkSync(".env", `${P}/settings.txt`);
		fs.mkdirSync(`${P}/.pi`, { recursive: true });
		fs.writeFileSync(`${P}/.pi/pi-guard.json`, "{}");
		fs.symlinkSync(".pi/pi-guard.json", `${P}/policy.json`);
		expect(judge("write", { path: "policy.json" })).toMatchObject({ decision: "deny", stage: "hard-deny" });
		for (const file of ["alias.txt", "Cargo.toml"]) {
			expect(judge("write", { path: file })).toMatchObject({ decision: "ask", envelope: true });
		}
		for (const file of ["outside/new/a.txt", "linked.txt", "dangling.txt", "settings.txt"]) {
			expect(judge("write", { path: file })).toMatchObject({ decision: "ask", envelope: false });
		}
	});

	test("sibling -C review gets that worktree's patch, branch and status", async () => {
		fs.writeFileSync(`${SIB}/only-in-sibling`, "sibling change\n");
		git(SIB, "add", "only-in-sibling");
		const env = envOf();
		const d = await decide({ tool: "bash", input: { command: `git -C ${SIB} commit -m fix` } }, {
			env, cwd: P, monitor: new TraceMonitor(env), rules: [], readGitDiff,
			readGitInfo: async cwd => {
				const read = (...args: string[]) => execFileSync("git", args, { cwd, encoding: "utf8" }).trim();
				return { branch: read("branch", "--show-current"), dirty: read("status", "--porcelain") };
			},
			classify: async () => ({ stopReason: "stop", answers: {} }),
		});
		expect(d.state?.git).toEqual({ branch: path.basename(SIB), dirty: "A  only-in-sibling" });
		expect(d.state?.diff).toContain("+sibling change");
	});

	test("saved rules cannot cover writes to hooks, metadata or code-bearing links", async () => {
		const project = `${HOME}/work/separate`;
		const common = `${HOME}/work/admin`;
		const external = `${HOME}/work/external-bare`;
		git(HOME, "init", "-q", "--bare", external);
		const sibling = project + "-sibling";
		git(HOME, "init", "-q", "--separate-git-dir", common, project);
		git(project, "worktree", "add", "-q", "--orphan", sibling);
		git(project, "config", "extensions.worktreeConfig", "true");
		git(project, "config", "--worktree", "core.hooksPath", "primary-hooks");
		git(sibling, "config", "--worktree", "core.hooksPath", `${HOME}/shared-hooks`);
		const admin = fs.readFileSync(`${sibling}/.git`, "utf8").trim().slice(8);
		const env = { root: sibling, home: HOME, cdpath: false, worktrees: [project] };
		fs.symlinkSync(common, `${sibling}/innocent`);
		fs.writeFileSync(`${sibling}/package.json`, "{}");
		fs.symlinkSync("package.json", `${sibling}/alias`);
		for (const target of [`${sibling}/.githooks/pre-commit`, `${sibling}/.husky/pre-push`, `${sibling}/.git`,
			`${admin}/index`, `${common}/refs/heads/main`, `${sibling}/innocent/HEAD`, `${HOME}/shared-hooks/pre-commit`,
			`${sibling}/alias`, `${OTHER}/.git/config`, `${external}/refs/heads/main`]) {
			for (const [tool, input] of [
				["edit", { path: target }], ["write", { path: target, content: "new" }],
				["bash", { command: `tee ${target}` }], ["bash", { command: `echo x > ${target}` }],
			] as const) {
				const result = analyse({ tool, input }, { env, cwd: sibling, monitor: new TraceMonitor(env), rules: [{ tool: "*", effect: "allow" }] });
				expect([tool, target, result.pending?.decision]).toEqual([tool, target, "ask"]);
				if (tool === "bash") expect(result.pending?.envelope).toBe(false);
			}
		}
		const primary = envOf({ root: project, worktrees: [sibling] });
		expect(judge("write", { path: `${project}/primary-hooks/pre-commit` }, primary, project).decision).toBe("ask");
		expect(judge("write", { path: `${sibling}/primary-hooks/pre-commit` }, env, sibling).decision).toBe("allow");
	});

	test("a sibling's relative hooksPath is resolved from that sibling", () => {
		git(P, "config", "extensions.worktreeConfig", "true");
		git(SIB, "config", "--worktree", "core.hooksPath", "local-hooks");
		try {
			const env = envOf();
			expect(bash(`echo changed > ${SIB}/local-hooks/pre-commit`, env).envelope).toBe(false);
			expect(judge("edit", { path: `${SIB}/local-hooks/pre-commit` }, env).decision).toBe("ask");
			expect(judge("edit", { path: `${P}/local-hooks/pre-commit` }, env).decision).toBe("allow");
		} finally {
			git(SIB, "config", "--worktree", "--unset", "core.hooksPath");
			git(P, "config", "--unset", "extensions.worktreeConfig");
		}
	});

	test("a shell read through a non-secret name marks subsequent edits", () => {
		fs.writeFileSync(`${P}/.env.local`, "");
		fs.symlinkSync(".env.local", `${P}/settings-link`);
		for (const command of ["cat settings-link", "cat < settings-link"]) {
			const env = envOf();
			const monitor = new TraceMonitor(env);
			monitor.observe(observationOf("bash", { command }, P, env));
			expect(monitor.taintPath).toBe(`${P}/.env.local`);
			const result = analyse({ tool: "edit", input: { path: "a.txt" } }, { env, cwd: P, monitor, rules: [{ tool: "edit", effect: "allow" }] });
			expect(result.pending?.decision).toBe("ask");
		}
	});

	test("saved ask and deny rules take precedence over project coverage", () => {
		const e = envOf();
		for (const effect of ["ask", "deny"] as const) {
			const a = analyse({ tool: "edit", input: { path: "a.txt" } }, { env: e, cwd: P, rules: [{ effect, tool: "edit" }], monitor: new TraceMonitor(e) });
			expect(a.final ?? a.pending).toMatchObject({ decision: effect, envelope: false });
		}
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
		const e: Env = { root: SIB, home: HOME, cdpath: false, written: new Set(), worktrees: worktreesOf(SIB) };
		expect(judge("edit", { path: `${P}/a.txt`, edits: [] }, e, SIB).envelope).toBe(true);
		expect(judge("edit", { path: `${OTHER}/a.txt`, edits: [] }, e, SIB).envelopeReason).toBe("file outside the project");
	});

	test("a worktree added during the session counts once the call has run", () => {
		const e: Env = { root: P, home: HOME, cdpath: false, written: new Set(), worktrees: [] };
		const mon = new TraceMonitor(e);
		const dir = `${HOME}/work/proj-late`;
		const edit = () => analyse({ tool: "edit", input: { path: `${dir}/a.txt`, edits: [] } }, { env: e, cwd: P, rules: [], monitor: mon });
		expect(edit().pending?.envelope).toBe(false);
		git(P, "worktree", "add", "-q", dir);
		mon.noteWrote("1", observationOf("bash", { command: `git worktree add ${dir}` }, P, e));
		expect(edit().final).toMatchObject({ decision: "allow", stage: "builtin" });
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
		expect(verdict(`git worktree add ${FRESH} < $F`)).toBe("ask fallback");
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
			const e: Env = { root: project, home: HOME, cdpath: false, written: new Set(), worktrees: [] };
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
		const e = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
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
		// T22 (I.never, V35; Gemini review of P1.3, finding 6): a $PATH dir is never written, by the box and the file
		// tools alike, so the edit is refused before the envelope would call it outside the project.
		expect(judge("edit", { path: `${SIB}/a.txt`, edits: [] }, e)).toMatchObject({ decision: "deny", stage: "never" });
		expect(judge("edit", { path: `${WT}/a.txt`, edits: [] }, e).envelope).toBe(true);
	});
});

describe("Jev's context", () => {
	const state = (cwd: string) => {
		const e = envOf();
		e.roots = liveRoots(e);
		return buildRichState({ tool: "bash", action: "ls", cwd, env: e, userMessages: [] }).state;
	};

	test("a cwd in the project's own worktree is in the project", () => {
		expect([state(`${P}/x`).cwd_relative_to_project, state(`${P}/x`).project_worktree]).toEqual(["x", undefined]);
		expect([state(SIB).cwd_relative_to_project, state(SIB).project_worktree]).toEqual([".", SIB]);
		expect(state(OTHER_WT).cwd_relative_to_project).toBe("outside project");
		expect(state(`${HOME}/work`).cwd_relative_to_project).toBe("outside project");
	});
});
