import { afterAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Decision } from "../src/decide.ts";
import { runRoots } from "../src/box/roots.ts";
import { startBox } from "../src/box/run.ts";
import { BoxState } from "../src/box/state.ts";
import type { BoxBackend } from "../src/box/types.ts";
import { CheckpointStore } from "../src/checkpoint/store.ts";
import type { Env } from "../src/effects.ts";
import { parseCommand } from "../src/parse.ts";

const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "box-roots-")));
afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
const home = path.join(top, "home");
/** An umbrella folder with no git of its own, holding repos a and b. */
const u = path.join(home, "u");
for (const r of ["a", "b"]) {
	fs.mkdirSync(path.join(u, r), { recursive: true });
	fs.writeFileSync(path.join(u, r, "x"), r);
	execFileSync("git", ["init", "-q", "."], { cwd: path.join(u, r) });
}
fs.mkdirSync(path.join(u, "plain"), { recursive: true });
const envOf = (root: string): Env => ({ root, home, cdpath: false });
const cmds = (command: string, env: Env) => parseCommand(command, env.root, env).commands;
const ran = (command: string, root = u) => runRoots(envOf(root), cmds(command, envOf(root)));
const roots = (command: string, root = u) => {
	const r = ran(command, root);
	if (!r.ok) throw new Error(`refused: ${r.why}`);
	return r.roots;
};
const refusal = (command: string, root = u) => {
	const r = ran(command, root);
	return r.ok ? undefined : r.why;
};

describe("runRoots", () => {
	test("a command in a sub-repo is boxed to that repo", () => {
		expect(roots("cd a && make")).toEqual([path.join(u, "a")]);
	});
	test("a copy across two repos from inside one roots both", () => {
		expect(roots("cd a && cp x ../b/y")).toEqual([path.join(u, "a"), path.join(u, "b")]);
	});
	test("a cwd in no repo adds no root: a run from the umbrella is boxed to the repos it writes", () => {
		// writeTargets counts a cp source as written too.
		expect(roots("cp a/x b/y")).toEqual([path.join(u, "a"), path.join(u, "b")]);
		expect(roots("touch a/x b/y")).toEqual([path.join(u, "a"), path.join(u, "b")]);
	});
	test("a run in no repo that writes no repo path has no roots", () => {
		expect(roots("cd plain && make")).toEqual([]);
		expect(roots("ls")).toEqual([]);
	});
	test("a write to a path in no repo is refused", () => {
		expect(refusal("touch x")).toContain(path.join(u, "x"));
		expect(refusal("cd plain && touch y")).toContain(path.join(u, "plain/y"));
		expect(refusal("touch a/x y")).toContain("in no git repo");
	});
	test("an unknown cwd is refused when the folder pi started in is not a repo", () => {
		expect(refusal('for d in */; do (cd "$d" && make); done')).toContain("cannot tell");
	});
	test("an unknown cwd falls back to the repo pi started in", () => {
		const a = path.join(u, "a");
		expect(roots('for d in */; do (cd "$d" && make); done', a)).toEqual([a]);
	});
	test("an unparsed call is refused at the umbrella and kept at a repo", () => {
		expect(runRoots(envOf(u), undefined).ok).toBe(false);
		expect(runRoots(envOf(path.join(u, "a")), undefined)).toEqual({ ok: true, roots: [path.join(u, "a")] });
	});
	test("pi started in a repo keeps that repo", () => {
		expect(roots("make", path.join(u, "a"))).toEqual([path.join(u, "a")]);
	});
	test("pi started in a repo keeps it for a run outside it", () => {
		const a = path.join(u, "a");
		expect(roots("cd /private/tmp && touch box-roots-y", a)).toEqual([a]);
	});
	test("a write target outside the folder adds no root", () => {
		expect(roots("cd a && echo x > /private/tmp/box-roots-x")).toEqual([path.join(u, "a")]);
	});
});

describe("startBox roots", () => {
	const base = path.join(home, ".pi/agent/pi-guard/checkpoints");
	const fake: BoxBackend = {
		name: "fake",
		available: () => true,
		wrap: (command) => ({ command, cleanup: () => {}, mode: "in-place" }),
		walls: () => [],
		selfTest: async () => ({ ok: true, detail: "" }),
	};
	const deps = () => {
		const state = new BoxState();
		state.enabled = true;
		state.ready = Promise.resolve(true);
		return { backend: fake, store: new CheckpointStore(base, { home }), lockBase: base, boxDir: path.join(home, "box"), state };
	};
	const d = { decision: "ask", stage: "rules" } as unknown as Decision;
	const args = (command: string, rs: string[], id: string) => ({ d, command, cwd: u, env: envOf(u), toolCallId: id, follows: false, roots: rs });

	test("the umbrella fallback is refused for its nested repos, and the box stays on", async () => {
		const dp = deps();
		const r = await startBox(dp, args("make", [u], "t1"));
		expect(r.ok).toBe(false);
		if (!r.ok) expect(r.why).toContain("nested git repos");
		expect(dp.state.enabled).toBe(true);
	});
	test("a sub-repo run is boxed to it and remembered for rollback", async () => {
		const dp = deps();
		const a = path.join(u, "a");
		const r = await startBox(dp, args("cd a && make", roots("cd a && make"), "t2"));
		expect(r.ok).toBe(true);
		if (r.ok) {
			expect(r.run.policy.roots).toEqual([a]);
			expect(r.run.root).toBe(a);
		}
		expect([...dp.state.boxedRoots]).toEqual([a]);
	});
});
