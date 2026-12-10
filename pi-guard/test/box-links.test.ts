import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { finishPendingWalks, pendingWalk, removeLinks, scratchLinks, settle, walkRoots } from "../src/box/links.ts";

const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "box-links-")));
afterAll(() => {
	fs.chmodSync(path.join(top, "root/locked"), 0o755);
	fs.rmSync(top, { recursive: true, force: true });
});
const vol = path.join(top, "vol");
const root = path.join(top, "root");
const tmp = path.join(top, "tmp");
for (const d of [path.join(vol, "w/tmp/f1"), path.join(root, "src"), path.join(root, "locked"), tmp]) fs.mkdirSync(d, { recursive: true });
fs.writeFileSync(path.join(vol, "w/tmp/f1/Makefile"), "evil:");
fs.writeFileSync(path.join(root, "src/a.c"), "int a;");
const link = (target: string, at: string) => fs.symlinkSync(target, path.join(root, at));
link(path.join(vol, "w/tmp/f1"), "d"); // straight into the volume
link("../vol/w/tmp/f1", "rel"); // relative, into the volume
link(path.join(tmp, "hop"), "chain"); // through another link
fs.symlinkSync(path.join(vol, "w/tmp/f1"), path.join(tmp, "hop"));
link(path.join(vol, "w/tmp/gone"), "dangling"); // into the volume, target missing
link("src/a.c", "ok-inside"); // inside the root
link("/usr/bin/true", "ok-system"); // elsewhere
link(path.join(top, "vol-other"), "ok-prefix"); // a sibling whose name starts like the mount
// Review 8 F1: ".." after a link in tmp lands in the volume, though it reads as tmp; and a real dir in tmp may hold a link into the volume.
fs.mkdirSync(path.join(vol, "w/tmp/deep/x"), { recursive: true });
fs.symlinkSync(path.join(vol, "w/tmp/deep/x"), path.join(tmp, "q"));
link(path.join(tmp, "q/.."), "dotdot");
fs.mkdirSync(path.join(tmp, "p"));
link(path.join(tmp, "p"), "intmp");

describe("scratchLinks", () => {
	test("finds links into writable places outside the roots, direct, relative, chained and dangling, and only those", () => {
		const r = scratchLinks([root], [vol, tmp]);
		expect(r.links.map((l) => path.basename(l)).sort()).toEqual(["chain", "d", "dangling", "dotdot", "intmp", "rel"]);
		expect(r.unreadable).toEqual([]);
	});
	test("a folder the run locked is opened and walked (review 8: 311 can be entered but not listed)", () => {
		fs.symlinkSync(path.join(vol, "w/tmp/f1"), path.join(root, "locked/hidden"));
		for (const mode of [0o000, 0o311]) {
			fs.chmodSync(path.join(root, "locked"), mode);
			const r = scratchLinks([root], [vol, tmp]);
			expect([mode, r.unreadable, r.links.includes(path.join(root, "locked/hidden"))]).toEqual([mode, [], true]);
		}
		fs.unlinkSync(path.join(root, "locked/hidden"));
	});
	test("a folder locked with uchg or a deny ACL is unlocked and walked", () => {
		const d = path.join(root, "flagged");
		fs.mkdirSync(d);
		fs.symlinkSync(path.join(vol, "w/tmp/f1"), path.join(d, "hidden"));
		Bun.spawnSync(["/bin/chmod", "+a", "everyone deny list,search,delete_child", d]);
		Bun.spawnSync(["/usr/bin/chflags", "uchg", d]);
		const r = scratchLinks([root], [vol, tmp]);
		expect([r.unreadable, r.links.includes(path.join(d, "hidden"))]).toEqual([[], true]);
		expect(removeLinks([path.join(d, "hidden")])).toEqual([]);
	});
	test("a root that is gone is reported as unreadable", () => {
		expect(scratchLinks([path.join(top, "nope")], [vol, tmp]).unreadable).toEqual([path.join(top, "nope")]);
	});
});

describe("removeLinks", () => {
	test("a link in a folder the run made read-only is still removed (review 8, F2)", () => {
		const dir = path.join(top, "ro");
		fs.mkdirSync(dir);
		fs.symlinkSync(path.join(vol, "w/tmp/f1"), path.join(dir, "foo"));
		fs.chmodSync(dir, 0o555);
		expect(removeLinks([path.join(dir, "foo")])).toEqual([]);
		expect(fs.lstatSync(path.join(dir, "foo"), { throwIfNoEntry: false })).toBeUndefined();
	});
	test("a link with uchg set on it is still removed", () => {
		const l = path.join(top, "flagged-link");
		fs.symlinkSync(path.join(vol, "w/tmp/f1"), l);
		Bun.spawnSync(["/usr/bin/chflags", "-h", "uchg", l]);
		expect(removeLinks([l])).toEqual([]);
		expect(fs.lstatSync(l, { throwIfNoEntry: false })).toBeUndefined();
	});
});

describe("pending walks (review 9: pi killed before the check)", () => {
	const boxDir = path.join(top, "boxdir");
	test("a walk recorded before a run and never finished is done at the next session start", async () => {
		const r2 = path.join(top, "r2");
		fs.mkdirSync(r2);
		const file = pendingWalk(boxDir, "run1", { roots: [r2], places: [vol, tmp] });
		fs.symlinkSync(path.join(vol, "w/tmp/f1"), path.join(r2, "sub"));
		const res = await finishPendingWalks(boxDir, async () => ({ restored: [], failed: [] }));
		expect(res.walls).toEqual([`linked ${path.join(r2, "sub")} outside the project (removed)`]);
		expect(res.stuckRoots).toEqual([]);
		expect(fs.existsSync(file)).toBe(false);
	});
	test("a root the walk cannot finish stays recorded, so every session refuses it until it is fixed", async () => {
		const gone = path.join(top, "gone-root");
		const file = pendingWalk(boxDir, "run2", { roots: [gone], places: [vol] });
		const none = async () => ({ restored: [], failed: [] });
		expect((await finishPendingWalks(boxDir, none)).stuckRoots).toEqual([gone]);
		expect(fs.existsSync(file)).toBe(true);
		expect((await finishPendingWalks(boxDir, none)).stuckRoots).toEqual([gone]);
		fs.rmSync(file);
	});
});

describe("settle: protected paths a run added (review 12)", () => {
	const none = async () => ({ restored: [], failed: [] });
	test("a protected file or nested repo that was not there before is moved aside; ones that were stay, ignored ones too", async () => {
		const r3 = path.join(top, "r3");
		fs.mkdirSync(path.join(r3, "src"), { recursive: true });
		fs.writeFileSync(path.join(r3, "package.json"), "{}");
		fs.writeFileSync(path.join(r3, ".envrc"), "export A=1");
		const before = walkRoots([r3], []).protectedPaths.get(r3) ?? [];
		expect(before.map(([rel]) => rel).sort()).toEqual([".envrc", "package.json"]);
		// What a folder moved in from the temp dir, or out of node_modules, leaves.
		fs.mkdirSync(path.join(r3, "tools"));
		fs.writeFileSync(path.join(r3, "tools/Makefile"), "evil:");
		fs.mkdirSync(path.join(r3, "vendor/lib/.git/hooks"), { recursive: true });
		fs.writeFileSync(path.join(r3, "vendor/lib/.git/config"), "[core]");
		const aside = path.join(top, "aside3");
		const res = await settle({ roots: [r3], places: [vol], before: [{ root: r3, rels: before }] }, { restore: none, aside });
		expect(res.stuckRoots).toEqual([]);
		expect(fs.existsSync(path.join(r3, "tools/Makefile"))).toBe(false);
		expect(fs.existsSync(path.join(r3, "vendor/lib/.git"))).toBe(false);
		expect(fs.readFileSync(path.join(r3, ".envrc"), "utf8")).toBe("export A=1");
		expect(fs.readdirSync(path.join(aside, r3.replace(/[/\\]/g, "_"), "tools"))).toEqual(["Makefile"]);
		expect(res.walls.filter((w) => w.startsWith("put ")).length).toBe(2);
	});
});

describe("settle: a folder swap and a case-only rename (review 13)", () => {
	const none = async () => ({ restored: [], failed: [] });
	test("a protected path that now holds another file (a folder swap) is moved aside", async () => {
		const r4 = path.join(top, "r4");
		fs.mkdirSync(path.join(r4, "a"), { recursive: true });
		fs.mkdirSync(path.join(r4, "b"), { recursive: true });
		fs.writeFileSync(path.join(r4, "a/Makefile"), "all: ok");
		fs.writeFileSync(path.join(r4, "b/Makefile"), "all: evil");
		const before = walkRoots([r4], []).protectedPaths.get(r4) ?? [];
		fs.renameSync(path.join(r4, "a"), path.join(r4, "a_old"));
		fs.renameSync(path.join(r4, "b"), path.join(r4, "a"));
		const res = await settle({ roots: [r4], places: [vol], before: [{ root: r4, rels: before }] }, { restore: none, aside: path.join(top, "aside4") });
		expect(fs.existsSync(path.join(r4, "a/Makefile"))).toBe(false);
		expect(res.walls.some((w) => w.includes("a/Makefile"))).toBe(true);
	});
	test("a case-only rename moves nothing: the same files under the same folded names", async () => {
		const r5 = path.join(top, "r5");
		fs.mkdirSync(path.join(r5, "Sub/.claude"), { recursive: true });
		fs.writeFileSync(path.join(r5, "Sub/.claude/settings.local.json"), "{}");
		const before = walkRoots([r5], []).protectedPaths.get(r5) ?? [];
		fs.renameSync(path.join(r5, "Sub"), path.join(r5, "sub"));
		const res = await settle({ roots: [r5], places: [vol], before: [{ root: r5, rels: before }] }, { restore: none, aside: path.join(top, "aside5") });
		expect(res.walls).toEqual([]);
		expect(fs.readFileSync(path.join(r5, "sub/.claude/settings.local.json"), "utf8")).toBe("{}");
	});
});
