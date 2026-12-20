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
	const a = { key: "folder:/x/y", kind: "folder" as const, path: "/x/y", undo: false };
	test("session and no leave an entry; once leaves none", () => {
		expect(answerEntry(a, "once")).toBeUndefined();
		expect(answerEntry(a, "session", "t")).toEqual({ type: "answer", key: "folder:/x/y", kind: "folder", path: "/x/y", scope: "session", undo: false, at: "t" });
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
			custom({ ...good, undo: "yes", at: 5 }),
		];
		expect(answerEntries(branch)).toEqual([good as NonNullable<typeof good>, { ...(good as NonNullable<typeof good>), undo: false, at: "" }]);
	});
});

describe("replayable (V37): a resumed answer is checked as its card was", () => {
	const gh = path.join(root, ".github");
	const vm = path.join(home, "vms/mac_jr");
	test("a folder a card could offer, and the exact protected path in a session folder, hold", () => {
		expect(replayable({ key: `folder:${vm}`, kind: "folder", path: vm }, b, env)).toBe(true);
		expect(replayable({ key: `folder:${vm}`, kind: "folder", path: path.dirname(vm) }, b, env)).toBe(true);
		expect(replayable({ key: `protected:${gh}`, kind: "protected", path: gh }, b, env)).toBe(true);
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
		for (const [key, kind, p] of bad) expect([key, p, replayable({ key, kind, path: p }, b, env)]).toEqual([key, p, false]);
	});
});

describe("previous builds load with standing.json and answer entries present (I.keep, additive state)", () => {
	const repo = path.resolve(import.meta.dir, "../..");
	const script = path.join(import.meta.dir, "fixtures", "old-build-load.ts");
	const modules = path.resolve(import.meta.dir, "../node_modules");
	for (const sha of ["aeb7e07", "a65ce6c"]) {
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
			expect(withNew.list).toEqual(without.list);
			expect(withNew.warnings).toEqual(without.warnings);
		}, 60_000);
	}
});
