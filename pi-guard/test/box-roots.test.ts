import { afterAll, describe, expect, spyOn, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Decision } from "../src/decide.ts";
import { runRoots, workDirs } from "../src/box/roots.ts";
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
	test("git -C, --git-dir and --work-tree name the repo git works in (trial 01a2637e)", () => {
		expect(roots("git -C a branch backup/x main")).toEqual([path.join(u, "a")]);
		expect(roots("git -C a branch x && git -C b branch y")).toEqual([path.join(u, "a"), path.join(u, "b")]);
		expect(roots("git --git-dir=b/.git --work-tree=b status")).toEqual([path.join(u, "b")]);
		expect(refusal('git -C "$d" branch x')).toContain("cannot tell");
	});

	test("workDirs: where the call's commands run, after cd and git -C, main path first", () => {
		const w = (s: string) => workDirs(envOf(u), cmds(s, envOf(u)));
		expect(w("cd a && make")[0]).toBe(path.join(u, "a"));
		expect(w("cd a && make && cd ../b && make")).toEqual(expect.arrayContaining([path.join(u, "a"), path.join(u, "b")]));
		expect(w("git -C b status")).toEqual(expect.arrayContaining([u, path.join(u, "b")]));
		expect(w('cd "$d" && make')).toEqual([]);
	});

	test("a write target outside the folder adds no root", () => {
		expect(roots("cd a && echo x > /private/tmp/box-roots-x")).toEqual([path.join(u, "a")]);
	});
});

describe("startBox roots", () => {
	const base = path.join(home, ".pi/agent/pi-guard/checkpoints");
	const shells: string[] = [];
	const fake: BoxBackend = {
		name: "fake",
		available: () => true,
		wrap: (command, _cwd, _policy, o) => (shells.push(o.shell), { command, cleanup: () => {}, mode: "in-place" }),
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
	test("the run is wrapped with the session's box shell", async () => {
		const dp = deps();
		dp.state.shell = { path: "/opt/x/bash", heredoc: true };
		const r = await startBox(dp, args("cd a && cat <<EOF\nx\nEOF", roots("cd a && make"), "t3"));
		expect(r.ok).toBe(true);
		expect(shells.at(-1)).toBe("/opt/x/bash");
	});
	test("with no shell that runs a heredoc from any cwd, a heredoc from a cwd outside the roots is refused before the checkpoint", async () => {
		const dp = deps();
		dp.state.shell = { path: "/bin/bash", heredoc: false };
		const snap = spyOn(dp.store, "snapshot");
		const r = await startBox(dp, args("cd a && python3 - <<'PY'\nprint(1)\nPY", roots("cd a && make"), "t4"));
		expect(r.ok).toBe(false);
		if (!r.ok) expect(r.why).toContain("brew install bash");
		expect(snap).not.toHaveBeenCalled();
		expect((await startBox(dp, args("cd a && make", roots("cd a && make"), "t5"))).ok).toBe(true);
		expect(shells.at(-1)).toBe("/bin/bash");
		// From a cwd in a root, bash 3.2 puts the temp file there, which the box can write.
		const a = path.join(u, "a");
		const inA = await startBox(dp, { ...args("python3 - <<'PY'\nprint(1)\nPY", [a], "t6"), cwd: a, env: envOf(a) });
		expect(inA.ok).toBe(true);
	});
});

describe("runRoots under a Boundary (T22, G7)", () => {
	const ra = fs.realpathSync(path.join(u, "a"));
	const rb = fs.realpathSync(path.join(u, "b"));
	const held = (root: string, folders: string[]): Env => ({ ...envOf(root), boundaryFolders: folders });
	const under = (command: string, root: string, folders: string[]) => {
		const e = held(root, folders);
		return runRoots(e, cmds(command, e));
	};
	test("a call in the start folder gets every folder, as at a65ce6c; one only in another folder gets that folder", () => {
		expect(under("touch x", path.join(u, "a"), [ra, rb])).toEqual({ ok: true, roots: [ra, rb] });
		expect(under("cp x ../b/y", path.join(u, "a"), [ra, rb])).toEqual({ ok: true, roots: [ra, rb] });
		expect(under("cd ../b && touch z", path.join(u, "a"), [ra, rb])).toEqual({ ok: true, roots: [rb] });
	});
	test("Gemini review of P1.2, finding 7: a program with unknown write targets, or a dynamic target, gets every folder", () => {
		// python3 writes what its script says: from the start folder the box writes every folder the Boundary lists.
		expect(under("python3 build.py", path.join(u, "a"), [ra, rb])).toEqual({ ok: true, roots: [ra, rb] });
		expect(under('cd /tmp && echo ok > "$REPO/a.txt"', path.join(u, "a"), [ra, rb])).toEqual({ ok: true, roots: [ra, rb] });
	});
	test("never refuses: a write outside every folder adds nothing, so the box cannot write there", () => {
		expect(under("touch y", path.join(u, "plain"), [ra])).toEqual({ ok: true, roots: [ra] });
		expect(under("touch y", u, [])).toEqual({ ok: true, roots: [] });
		// The same calls without a Boundary are refused (the aeb7e07 rule).
		expect(refusal("touch y", u)).toContain("in no git repo");
	});
	test("an unknown cwd or an unparsed call gets every folder", () => {
		const e = held(path.join(u, "a"), [ra, rb]);
		expect(runRoots(e, undefined)).toEqual({ ok: true, roots: [ra, rb] });
	});
});
