import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scratchLinks } from "../src/box/links.ts";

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

describe("scratchLinks", () => {
	test("finds links into the volume, direct, relative, chained and dangling, and only those", () => {
		const r = scratchLinks([root], vol);
		expect(r.links.map((l) => path.basename(l)).sort()).toEqual(["chain", "d", "dangling", "rel"]);
		expect(r.unreadable).toEqual([]);
	});
	test("a folder the walk cannot read is reported, so the caller can fail closed", () => {
		fs.chmodSync(path.join(root, "locked"), 0o000);
		try {
			expect(scratchLinks([root], vol).unreadable).toEqual([path.join(root, "locked")]);
		} finally {
			fs.chmodSync(path.join(root, "locked"), 0o755);
		}
	});
	test("a root that is gone is reported as unreadable", () => {
		expect(scratchLinks([path.join(top, "nope")], vol).unreadable).toEqual([path.join(top, "nope")]);
	});
});
