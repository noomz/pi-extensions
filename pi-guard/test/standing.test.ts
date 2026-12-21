/**
 * SPEC-boundary I.keep, V21, V28 (T22, P1.4): the session answer entries, the check a resumed answer passes, and the
 * previous builds (aeb7e07, a65ce6c) loading with the new state present (standing.json, answer entries).
 */
import { afterAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildBoundary } from "../src/boundary.ts";
import { replayable } from "../src/box/walls.ts";
import type { Env } from "../src/effects.ts";
import { answerEntries, answerEntry, LOG_TYPE } from "../src/log.ts";

const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-standing-")));
afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
const home = path.join(top, "home");
const root = path.join(home, "proj");
fs.mkdirSync(root, { recursive: true });
execFileSync("git", ["init", "-q", "."], { cwd: root });
const env: Env = { root, home, cdpath: false, worktrees: [] };
const b = buildBoundary(env, { live: [] });
const custom = (data: unknown) => ({ type: "custom", customType: LOG_TYPE, data });

describe("answer entries (I.keep, V21)", () => {
	const a = { key: "folder:/x/y", kind: "folder" as const, path: "/x/y", undo: false, root: "/r" };
	test("session and no leave an entry; once leaves none", () => {
		expect(answerEntry(a, "once")).toBeUndefined();
		expect(answerEntry(a, "session", "t")).toEqual({ type: "answer", key: "folder:/x/y", kind: "folder", path: "/x/y", scope: "session", undo: false, root: "/r", at: "t" });
		expect(answerEntry(a, "no", "t")?.scope).toBe("refused");
	});
	test("answerEntries reads them back in order and skips a malformed one (F7)", () => {
		const good = answerEntry(a, "session", "t");
		const branch = [
			custom(good),
			null,
			7,
			{ type: "custom", customType: "other", data: good },
			custom({ ...good, key: 3 }),
			custom({ ...good, key: "protected:/x/y" }),
			custom({ ...good, path: "rel/y" }),
			custom({ ...good, scope: "standing" }),
			custom({ ...good, kind: "door" }),
			custom({ v: 1, toolCallId: "t1" }),
			custom({ ...good, undo: "yes", at: 5, root: 7 }),
		];
		expect(answerEntries(branch)).toEqual([good as NonNullable<typeof good>, { ...(good as NonNullable<typeof good>), undo: false, root: "", at: "" }]);
	});
});

describe("replayable (V37): a resumed answer is checked as its card was", () => {
	const gh = path.join(root, ".github");
	const vm = path.join(home, "vms/mac_jr");
	test("a folder a card could offer, and the exact protected path in a session folder, hold", () => {
		expect(replayable({ key: `folder:${vm}`, kind: "folder", path: vm }, b, env)).toEqual({ undo: false });
		expect(replayable({ key: `folder:${vm}`, kind: "folder", path: path.dirname(vm) }, b, env)).toEqual({ undo: false });
		expect(replayable({ key: `protected:${gh}`, kind: "protected", path: gh }, b, env)).toEqual({ undo: true });
	});
	test("never lists, guard paths, home, root, a session folder's ancestor, a git hook or config path, another key: never", () => {
		const bad: [string, "folder" | "protected", string][] = [
			[`folder:${home}/.ssh/x`, "folder", path.join(home, ".ssh")],
			[`folder:${home}/.pi/agent/pi-guard/x`, "folder", path.join(home, ".pi/agent/pi-guard")],
			[`folder:${root}`, "folder", home],
			["folder:/x", "folder", "/"],
			[`folder:${vm}`, "folder", path.join(home, "other")],
			[`protected:${root}/.git/hooks/pre-commit`, "protected", path.join(root, ".git/hooks/pre-commit")],
			[`protected:${root}/.git/config`, "protected", path.join(root, ".git/config")],
			[`protected:${home}/elsewhere/.github`, "protected", path.join(home, "elsewhere/.github")],
			[`protected:${gh}`, "protected", path.join(root, ".github2")],
			[`protected:${home}/.pi/agent/pi-guard/standing.json`, "protected", path.join(home, ".pi/agent/pi-guard/standing.json")],
		];
		for (const [key, kind, p] of bad) expect([key, p, replayable({ key, kind, path: p }, b, env)]).toEqual([key, p, undefined]);
	});
	test("G-P1.4-1: an exact path in a session folder that no card offers (not .github, not a protected name, not the folder's .git) is never granted", () => {
		for (const p of [path.join(root, "README.md"), path.join(root, ".git"), path.join(root, "src/a.ts")]) expect([p, replayable({ key: `protected:${p}`, kind: "protected", path: p }, b, env)]).toEqual([p, undefined]);
	});
	test("G-P1.4-2: a path that is not as the card wrote it (not its real path: a trailing slash, a dot, /tmp for /private/tmp, a case variant, a link) is never granted", () => {
		fs.mkdirSync(path.join(home, "work/proj2"), { recursive: true });
		fs.symlinkSync(path.join(home, "work"), path.join(home, "worklink"));
		const bad: [string, string][] = [
			["/private/tmp/", "/private/tmp/"],
			["/tmp/x", "/tmp"],
			["/Volumes/.", "/Volumes/."],
			[`${home}/work/.`, `${home}/work/.`],
			[`${home}/worklink/proj2`, `${home}/worklink`],
			[`${home}/WORK/proj2`, `${home}/WORK/proj2`],
		];
		for (const [first, p] of bad) expect([first, p, replayable({ key: `folder:${first}`, kind: "folder", path: p }, b, env)]).toEqual([first, p, undefined]);
		expect(replayable({ key: `protected:${root}/sub/../.github`, kind: "protected", path: `${root}/sub/../.github` }, b, env)).toBeUndefined();
		// As the card wrote it, the same folder holds.
		expect(replayable({ key: `folder:${home}/work/proj2`, kind: "folder", path: `${home}/work` }, b, env)).toEqual({ undo: false });
	});
	test("G-P1.4-4: a folder at or inside a session folder is never granted as a folder", () => {
		for (const p of [root, path.join(root, "nested"), path.join(root, "nested/deeper")]) expect([p, replayable({ key: `folder:${p}`, kind: "folder", path: p }, b, env)]).toEqual([p, undefined]);
	});
	test("G-P1.4-6: the wider folder is not granted when it holds a folder refused on the branch; the folder first offered still is", () => {
		const refused = [`folder:${path.join(home, "vms/secret")}`];
		const first = path.join(home, "vms/other");
		expect(replayable({ key: `folder:${first}`, kind: "folder", path: path.join(home, "vms") }, b, env, refused)).toBeUndefined();
		expect(replayable({ key: `folder:${first}`, kind: "folder", path: first }, b, env, refused)).toEqual({ undo: false });
	});
	test("G-P1.4-7: an exact path takes its undo from the session folder holding it, not from the entry", () => {
		const noUndo = { ...b, folders: b.folders.map((f) => ({ ...f, undo: false })) };
		expect(replayable({ key: `protected:${gh}`, kind: "protected", path: gh }, noUndo, env)).toEqual({ undo: false });
		expect(replayable({ key: `protected:${gh}`, kind: "protected", path: gh }, b, env)).toEqual({ undo: true });
	});
});

describe("previous builds load with standing.json and answer entries present (I.keep, additive state)", () => {
	const repo = path.resolve(import.meta.dir, "../..");
	const script = path.join(import.meta.dir, "fixtures", "old-build-load.ts");
	const modules = path.resolve(import.meta.dir, "../node_modules");
	for (const sha of ["aeb7e07", "a65ce6c", "f432068"]) {
		test(`${sha}: session_start completes, logEntries and /guard list are the same as without them`, () => {
			const dir = path.join(top, sha);
			fs.mkdirSync(dir, { recursive: true });
			execFileSync("sh", ["-c", 'git -C "$1" archive "$2" pi-guard | tar -x -C "$3"', "sh", repo, sha, dir]);
			const tree = path.join(dir, "pi-guard");
			fs.symlinkSync(modules, path.join(tree, "node_modules"));
			const run = (mode: string) => JSON.parse(execFileSync("bun", [script, tree, mode], { encoding: "utf8", maxBuffer: 16 << 20 }).trim().split("\n").at(-1) as string);
			const without = run("without");
			const withNew = run("with");
			expect(without.error).toBeUndefined();
			expect(withNew.error).toBeUndefined();
			expect(withNew.started).toBe(true);
			expect(withNew.logEntries).toEqual(without.logEntries);
			expect(withNew.logEntries.length).toBe(1);
			expect(withNew.list.join("\n")).toContain("docs/**");
			// T23 P2.5: the admit key in pi-guard.json is new to these builds. They ignore it with their unknown-key warning
			// and nothing else changes (I.admit, additive state).
			const admitWarn = (w: string) => /pi-guard\.json: unknown key "admit" ignored$/.test(w);
			expect(withNew.warnings.filter(admitWarn).length).toBe(1);
			expect(withNew.warnings.filter((w: string) => !admitWarn(w))).toEqual(without.warnings);
			const strip = (notes: string[]) => notes.map((n) => n.split("\n").filter((l) => !admitWarn(l)).join("\n"));
			expect(withNew.list.join("\n").split("\n").filter(admitWarn).length).toBe(1);
			expect(strip(withNew.list)).toEqual(without.list);
		}, 60_000);
	}
	// T24 review G1 test 14: the step 3 base (9c73fae) and aeb7e07 load with P3.1's state present (an owner record with a
	// start time, a .jobs record, job marker folders and probes, a walk with an owner, job and jobs-end log entries, a
	// box-result with jobScan and jobWalls) and nothing they show changes.
	for (const sha of ["aeb7e07", "9c73fae"]) {
		test(`${sha}: P3.1's job state is ignored: logEntries, /guard list and warnings are as without it`, () => {
			const dir = path.join(top, `jobs-${sha}`);
			fs.mkdirSync(dir, { recursive: true });
			execFileSync("sh", ["-c", 'git -C "$1" archive "$2" pi-guard | tar -x -C "$3"', "sh", repo, sha, dir]);
			const tree = path.join(dir, "pi-guard");
			fs.symlinkSync(modules, path.join(tree, "node_modules"));
			const run = (mode: string) => JSON.parse(execFileSync("bun", [script, tree, mode], { encoding: "utf8", maxBuffer: 16 << 20 }).trim().split("\n").at(-1) as string);
			const without = run("without");
			const jobs = run("jobs");
			expect(jobs.error).toBeUndefined();
			expect(jobs.started).toBe(true);
			expect(jobs.logEntries).toEqual(without.logEntries);
			expect(jobs.logEntries.length).toBe(1);
			expect(jobs.list).toEqual(without.list);
			expect(jobs.warnings).toEqual(without.warnings);
		}, 60_000);
	}
});
