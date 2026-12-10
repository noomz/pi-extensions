import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { removeLinks, scratchLinks } from "../src/box/links.ts";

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
