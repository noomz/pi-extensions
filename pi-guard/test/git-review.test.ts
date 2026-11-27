import { afterAll, beforeAll, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { askSample } from "../bench/ui-samples.ts";
import { buildAskModel } from "../src/ui.ts";
import { DEFAULT_THRESHOLDS, decide } from "../src/decide.ts";
import { hasWorktreeFilter, pushSummary, readGitDiff, readGitInfo } from "../src/git-review.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { parseRule, type Rule } from "../src/rules.ts";
import { globalGitConfig } from "./git-config.ts";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "guard-review-"));
const destination = path.join(root, "destination.git");
const env = { root, home: os.homedir(), cdpath: false };
const git = (...args: string[]) => execFileSync("git", ["-C", root, ...args], { encoding: "utf8" });
const user = "Fix the login typo and commit it.";

beforeAll(() => {
	git("init", "-q");
	// Import two fixture snapshots without invoking commit hooks or contacting a remote.
	const snapshots = ["base", "outgoing"].map((body, i) =>
		`commit refs/heads/topic\ncommitter Dev <dev@example.test> ${1000000000 + i} +0000\ndata 4\ntest\nM 100644 inline login\ndata ${body.length}\n${body}\n\n`);
	execFileSync("git", ["-C", root, "fast-import", "--quiet"], { input: snapshots.join("") });
	git("symbolic-ref", "HEAD", "refs/heads/topic");
	git("read-tree", "HEAD");
	git("clone", "-q", "--bare", root, destination);
	git("--git-dir", destination, "update-ref", "refs/heads/current", "topic");
	git("--git-dir", destination, "update-ref", "refs/heads/topic", "topic~");
	git("config", "alias.record", "commit");
	git("remote", "add", "origin", destination);
	git("update-ref", "refs/remotes/origin/topic", "topic~");
	git("update-ref", "refs/remotes/origin/current", "topic");
	git("config", "branch.topic.remote", "origin");
	git("config", "branch.topic.merge", "refs/heads/topic");
	fs.writeFileSync(path.join(root, "login"), "staged typo fix\ntoken=ghp_123456789012345678901234567890\n");
	git("add", "login");
	fs.writeFileSync(path.join(root, "login"), "unstaged change\n");
	fs.mkdirSync(path.join(root, "sub"));
});
afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

function review(command: string, rule?: string, diffReader = readGitDiff) {
	return decide({ tool: "bash", input: { command } }, {
		env, cwd: root,
		rules: rule ? [{ ...parseRule(rule, env).rule as Rule, net: true }] : [], monitor: new TraceMonitor(env),
		userMessages: [user], readGitDiff: diffReader,
		classify: async () => ({ stopReason: "stop", answers: { decision: { type: "choice", probabilities: { allow: 1 } } } }),
	});
}

test("a saved commit rule still sends the staged patch and request to Jev", async () => {
	const d = await review('cd sub && git commit -m typo', "git commit *");
	expect(d.stage).toBe("jev");
	expect(d.state?.recent_user_messages).toEqual([user]);
	expect(d.state?.diff).toContain("+staged typo fix");
	expect(d.state?.diff).toContain("[REDACTED]");
	expect(d.state?.diff).not.toContain("ghp_");
	expect(d.state?.diff).not.toContain("unstaged change");
	expect(d.decision).toBe("allow");
});

test.each(["git push", "git -C sub push -u origin topic", "git push origin HEAD:topic"])("%s sends only outgoing commits for the selected destination", async (command) => {
	const d = await review(command, "git push *");
	expect(d.state?.diff).toContain("+outgoing");
	expect(d.state?.diff).not.toContain("staged");
	expect(d.decision).toBe("ask");
});

test.each(["git add login && git commit -m typo", "git commit --amend -m typo", "git commit -- login", "git commit login", "git commit --fixup HEAD", "git commit -C HEAD", "git commit -c HEAD", "git commit --reuse-message=HEAD", "git commit --include login", "git commit --only login", "git -C /nonexistent commit", "git push origin topic:other"])("%s cannot auto-allow an unverified patch", async (command) => {
	const d = await review(command);
	expect(d.decision).toBe("ask");
	expect(d.envelope).toBe(false);
	expect(d.state?.diff).toBeUndefined();
});

test("an explicit push destination can already contain the source while the upstream is behind", async () => {
	const d = await review("git push origin topic:current");
	expect(d.state?.diff).toBe("(empty git diff)");
	const summary = await pushSummary({ kind: "push", cwd: root, args: ["origin", "topic:current"] });
	expect(summary).toMatchObject({ commits: 0, files: [] });
});

test.each(["-a -m typo", "-am typo", "--all -m typo"])("commit %s reviews the tracked working tree against HEAD", async args => {
	const d = await review(`git commit ${args}`, "git commit *");
	expect(d.state?.diff).toBe(git("diff", "HEAD", "--", "login"));
	expect(d.decision).toBe("allow");
});

test.each(["git record -m x", "git unknown-alias", "git fast-import", "git commit-tree HEAD", "git update-ref refs/heads/test HEAD",
	"git merge topic", "git pull", "git rebase topic", "git cherry-pick HEAD", "git revert HEAD", "git am mail",
	"git stash", "git stash push", "git stash save", "git send-email series.patch", "gh pr create", "gh -R org/repo pr create",
	"gh repo sync", "gh api -XPATCH repos/a/b", "gh api repos/a/b -f title=test", "gh api graphql", "gh api -iXPATCH repos/a/b",
	"gh release create v1", "gh release upload v1 file"])("%s needs fresh review even with a saved network rule", async command => {
	const d = await review(command, command.split(" ")[0] + " *");
	expect(d).toMatchObject({ stage: "jev", decision: "ask", envelope: false });
	expect(d.state?.diff).toBeUndefined();
	if (command.includes("send-email")) expect(d.envelopeReason).toContain("net");
});

test.each(["different push URL", "multiple push URLs", "missing old ref", "unreachable destination"])("%s gives neither Jev nor the card a patch", async scenario => {
	let ref = "topic";
	if (scenario === "different push URL") git("config", "remote.origin.pushurl", root);
	if (scenario === "multiple push URLs") {
		git("config", "--add", "remote.origin.pushurl", destination);
		git("config", "--add", "remote.origin.pushurl", destination);
	}
	if (scenario === "missing old ref") {
		ref = "missing";
		git("update-ref", "refs/remotes/origin/missing", "topic");
	}
	if (scenario === "unreachable destination") git("remote", "set-url", "origin", "https://example.invalid/repo.git");
	try {
		const args = ["origin", `topic:${ref}`];
		const d = await review(`git push ${args.join(" ")}`, "git push *");
		expect(d.decision).toBe("ask");
		expect(d.state?.diff).toBeUndefined();
		expect(await pushSummary({ kind: "push", cwd: root, args })).toBeUndefined();
	} finally {
		if (scenario.includes("URL")) git("config", "--unset-all", "remote.origin.pushurl");
		git("remote", "set-url", "origin", destination);
	}
});

test("the destination ref wins over stale tracking data", async () => {
	git("update-ref", "refs/remotes/origin/topic", "topic");
	const d = await review("git push origin topic");
	expect(d.state?.diff).toContain("+outgoing");
	expect(await pushSummary({ kind: "push", cwd: root, args: ["origin", "topic"] })).toMatchObject({ commits: 1 });
});

test("a staged patch clipped for the classifier still needs a person", async () => {
	const large = path.join(root, "large");
	fs.writeFileSync(large, "a".repeat(20000) + "\n");
	git("add", "large");
	try {
		const d = await review("git commit -m typo");
		expect(d.state?.diff).toContain("chars]");
		expect(d.envelope).toBe(false);
		expect(d.decision).toBe("ask");
	} finally {
		git("update-index", "--force-remove", "large");
	}
});

test.each(["config user.name Dev", "config --local --unset user.name", "config set user.name Dev",
	"config --file settings --add review.note item", "config -- user.name --get", "config user.name --get", "apply changes.patch",
	"apply --check --apply changes.patch", "apply --stat --no-stat changes.patch", "apply --include --stat changes.patch",
	"apply -- --stat", "am changes.patch"])("git %s needs fresh review of the write destination", async args => {
	const d = await review(`git ${args}`, "git *");
	expect(d.stage).toBe("jev");
	expect(d.state?.diff).toBeUndefined();
});

test.each(["config --get user.name", "config --list", "config --get-regexp user", "config --show-origin user.name",
	"apply --check changes.patch", "apply --stat changes.patch", "apply --numstat changes.patch", "apply --binary --stat changes.patch"])("git %s retains saved coverage", async args => {
	expect(await review(`git ${args}`, "git *")).toMatchObject({ stage: "rule", decision: "allow" });
});

test.each(["vcs", "receivepack", "helper URL", "--receive-pack", "--exec"])("%s makes both outgoing patch consumers report unavailable", async override => {
	const args = ["origin", "topic"];
	if (override === "helper URL") git("remote", "set-url", "origin", `helper::${destination}`);
	else if (override.startsWith("--")) args.unshift(`${override}=custom`);
	else git("config", `remote.origin.${override}`, "custom");
	try {
		const d = await review(`git push ${args.join(" ")}`, "git push *");
		expect(d.decision).toBe("ask");
		expect(d.state?.diff).toBeUndefined();
		expect(await pushSummary({ kind: "push", cwd: root, args })).toBeUndefined();
	} finally {
		if (override === "helper URL") git("remote", "set-url", "origin", destination);
		else if (!override.startsWith("--")) git("config", "--unset", `remote.origin.${override}`);
	}
});

test.each(["clean", "process"])("an included filter.%s makes only the worktree patch unavailable", async kind => {
	const config = path.join(root, "included.gitconfig");
	git("config", "--file", config, `filter.example.${kind}`, "");
	git("config", "include.path", config);
	try {
		const tracked = await review("git commit -am typo", "git *");
		expect(tracked.state?.diff).toBeUndefined();
		expect(tracked.decision).toBe("ask");
		expect(await readGitInfo(root)).toEqual({ branch: "topic" });
		expect((await review("git commit -m typo")).state?.diff).toContain("+staged typo fix");
	} finally {
		git("config", "--unset", "include.path");
	}
});

test("system filters and local smudge-only filters permit worktree evidence", () => {
	expect(hasWorktreeFilter([
		{ scope: "system", name: "filter.lfs.clean" },
		{ scope: "system", name: "filter.lfs.process" },
		{ scope: "local", name: "filter.lfs.smudge" },
	])).toBe(false);
});

test("a global filter permits worktree evidence until the repository overrides the same key", async () => {
	const key = "filter.lfs.clean";
	git("config", "--file", globalGitConfig, key, "cat");
	try {
		expect((await readGitInfo(root))?.dirty).toContain("login");
		expect((await review("git commit -am typo")).state?.diff).toContain("+unstaged change");
		git("config", "--local", key, "cat");
		try {
			expect(await readGitInfo(root)).toEqual({ branch: "topic" });
			expect((await review("git commit -am typo")).state?.diff).toBeUndefined();
		} finally {
			git("config", "--local", "--unset", key);
		}
	} finally {
		git("config", "--file", globalGitConfig, "--unset", key);
	}
});

test("a worktree filter disables status and worktree patch collection", async () => {
	git("config", "extensions.worktreeConfig", "true");
	try {
		git("config", "--worktree", "filter.example.clean", "cat");
		try {
			expect(await readGitInfo(root)).toEqual({ branch: "topic" });
			expect((await review("git commit -am typo")).state?.diff).toBeUndefined();
		} finally {
			git("config", "--worktree", "--unset", "filter.example.clean");
		}
	} finally {
		git("config", "--unset", "extensions.worktreeConfig");
	}
});

test("a command-scope filter disables status and worktree patch collection", async () => {
	const previous = process.env.GIT_CONFIG_PARAMETERS;
	process.env.GIT_CONFIG_PARAMETERS = "'filter.example.process'=''";
	try {
		expect(await readGitInfo(root)).toEqual({ branch: "topic" });
		expect((await review("git commit -am typo")).state?.diff).toBeUndefined();
	} finally {
		if (previous === undefined) delete process.env.GIT_CONFIG_PARAMETERS;
		else process.env.GIT_CONFIG_PARAMETERS = previous;
	}
});

test("the tainted push card reports unscanned binary contents", async () => {
	const snap = "commit refs/heads/binary\ncommitter Dev <dev@example.test> 1000000002 +0000\ndata 4\ntest\nfrom refs/heads/topic\nM 100644 inline icon\ndata 2\n\0x\n\n";
	execFileSync("git", ["-C", root, "fast-import", "--quiet"], { input: snap });
	const args = ["origin", "binary:topic"];
	const pushDiff = await pushSummary({ kind: "push", cwd: root, args });
	const { model } = askSample("git push origin binary:topic", { taint: true, pushDiff });
	expect(model.diffSummary).toContain("binary contents were not scanned");
	expect(model.diffSummary).not.toContain("no secret values found");
});

test.each(["Binary files a/icon and b/icon differ", "GIT binary patch"])("the commit card reports %s even past Jev's clip limit", async marker => {
	const label = "git commit -m icon";
	const d = await review(label, "git *", async () => "x".repeat(20000) + "\n" + marker + "\n");
	const model = buildAskModel({ tool: "bash", label, cwd: root, env, decision: d, saved: [], plan: { options: [], uncovered: [] },
		trusted: true, thresholds: DEFAULT_THRESHOLDS, taint: { what: "read .env", file: ".env", stepsAgo: 1 } });
	expect(d.decision).toBe("ask");
	expect(model.diffSummary).toContain("binary contents were not scanned");
});

test("review collects branch, status and patches without starting the repository fsmonitor", async () => {
	const trace = path.join(root, "git.trace");
	const previous = process.env.GIT_TRACE2_EVENT;
	git("config", "core.fsmonitor", "/usr/bin/false");
	process.env.GIT_TRACE2_EVENT = trace;
	try {
		const info = await readGitInfo(root);
		expect(info?.branch).toBe("topic");
		expect(info?.dirty).toContain("login");
		expect((await review("git commit -am typo")).state?.diff).toContain("+unstaged change");
		expect(await pushSummary({ kind: "push", cwd: root, args: ["origin", "topic"] })).toMatchObject({ commits: 1 });
		const events = fs.readFileSync(trace, "utf8");
		expect(events).toContain('"event":"start"');
		expect(events).not.toContain("/usr/bin/false");
	} finally {
		if (previous === undefined) delete process.env.GIT_TRACE2_EVENT;
		else process.env.GIT_TRACE2_EVENT = previous;
		git("config", "--unset", "core.fsmonitor");
	}
});
