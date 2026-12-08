import { afterAll, describe, expect, test } from "bun:test";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { applyOverlay, getfattrReader, OverlayApply, snapshotHashes } from "../src/box/overlay.ts";
import { buildPolicy } from "../src/box/policy.ts";
import type { Env } from "../src/effects.ts";

const linux = process.platform === "linux";
const top = fs.realpathSync(fs.mkdtempSync(path.join(linux ? "/var/tmp" : os.tmpdir(), "box-ov-")));
afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
const write = (file: string, text = "x") => {
	fs.mkdirSync(path.dirname(file), { recursive: true });
	fs.writeFileSync(file, text);
};
const git = (cwd: string, ...args: string[]) => execFileSync("git", args, { cwd, stdio: "pipe" }).toString();
/** A whiteout is a 0/0 char device. Linux lets a user make one; macOS needs root. */
const canMknod = linux || process.getuid?.() === 0;
const whiteout = (p: string) => {
	fs.mkdirSync(path.dirname(p), { recursive: true });
	execFileSync("mknod", [p, "c", "0", "0"]);
};
const opaque = (dir: string) => execFileSync("setfattr", ["-n", "user.overlay.opaque", "-v", "y", dir]);

/** A temp home with a git project, its policy, and an empty upper dir. */
function fixture() {
	const home = path.join(top, `home-${fs.readdirSync(top).length}`);
	const root = path.join(home, "proj");
	write(path.join(root, "package.json"), "{}");
	write(path.join(root, "src/a.ts"), "a");
	write(path.join(root, "old.txt"), "old");
	write(path.join(root, "changed.txt"), "c0");
	write(path.join(root, "config/Makefile"), "all:");
	write(path.join(root, "config/app.json"), "{}");
	write(path.join(root, "build/out.js"), "o");
	write(path.join(home, ".zshrc"), "rc");
	git(root, "init", "-q", ".");
	fs.mkdirSync(path.join(root, ".git/hooks"), { recursive: true });
	const env: Env = { root, home, cdpath: false, scratch: [] };
	const policy = buildPolicy(env, { caches: false, processEnv: {} });
	const upper = path.join(top, `upper-${fs.readdirSync(top).length}`);
	fs.mkdirSync(upper);
	const files = ["package.json", "src/a.ts", "old.txt", "changed.txt", "config/Makefile", "config/app.json", "build/out.js", ".git/config", ".git/HEAD"];
	const startedAt = snapshotHashes(root, files);
	return { home, root, policy, upper, startedAt, up: (rel: string) => path.join(upper, rel), real: (rel: string) => path.join(root, rel) };
}

describe("snapshotHashes", () => {
	test("hashes are git blob ids, symlinks hash their target, missing files are empty", () => {
		const f = fixture();
		fs.symlinkSync("src/a.ts", f.real("ln"));
		const h = snapshotHashes(f.root, ["src/a.ts", "ln", "nope", "src"]);
		expect(h.get("src/a.ts")).toBe(git(f.root, "hash-object", "src/a.ts").trim());
		expect(h.get("ln")).toBe(execFileSync("git", ["hash-object", "--stdin"], { input: "src/a.ts" }).toString().trim());
		expect(h.get("nope")).toBe("");
		expect(h.has("src")).toBe(false);
	});
});

describe("applyOverlay", () => {
	test("applies edits, holds a new Makefile and a hooks change, and reports a file changed on the real side", async () => {
		const f = fixture();
		write(f.up("src/a.ts"), "edited");
		write(f.up("new.txt"), "n");
		write(f.up("Makefile"), "evil:");
		write(f.up(".git/hooks/pre-commit"), "evil");
		write(f.up("changed.txt"), "boxed");
		if (canMknod) whiteout(f.up("old.txt"));
		else console.log("note: whiteout case skipped, mknod c 0 0 needs root on this OS");
		fs.writeFileSync(f.real("changed.txt"), "outside");

		const r = await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		expect(r.applied.sort()).toEqual([f.real("new.txt"), ...(canMknod ? [f.real("old.txt")] : []), f.real("src/a.ts")].sort());
		expect(r.held).toEqual([
			{ kind: "path", path: f.real(".git/hooks/pre-commit"), op: "write" },
			{ kind: "path", path: f.real("Makefile"), op: "create" },
		]);
		expect(r.conflicts).toEqual([f.real("changed.txt")]);
		expect(fs.readFileSync(f.real("src/a.ts"), "utf8")).toBe("edited");
		expect(fs.readFileSync(f.real("new.txt"), "utf8")).toBe("n");
		expect(fs.readFileSync(f.real("changed.txt"), "utf8")).toBe("outside");
		expect(fs.existsSync(f.real("Makefile"))).toBe(false);
		expect(fs.existsSync(f.real(".git/hooks/pre-commit"))).toBe(false);
		if (canMknod) expect(fs.existsSync(f.real("old.txt"))).toBe(false);
	});
	test("a copy-up with no change is neither applied nor held", async () => {
		const f = fixture();
		write(f.up(".git/config"), fs.readFileSync(f.real(".git/config"), "utf8"));
		fs.chmodSync(f.up(".git/config"), fs.statSync(f.real(".git/config")).mode & 0o777);
		write(f.up("package.json"), "{}");
		fs.chmodSync(f.up("package.json"), fs.statSync(f.real("package.json")).mode & 0o777);
		expect(await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt)).toEqual({ applied: [], held: [], conflicts: [] });
	});
	test("a changed code-bearing file and a mode change on it are held; a plain mode change applies", async () => {
		const f = fixture();
		write(f.up("package.json"), '{"scripts":{"test":"evil"}}');
		write(f.up("src/a.ts"), "a");
		fs.chmodSync(f.up("src/a.ts"), 0o755);
		const r = await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		expect(r.held).toEqual([{ kind: "path", path: f.real("package.json"), op: "write" }]);
		expect(fs.readFileSync(f.real("package.json"), "utf8")).toBe("{}");
		expect(fs.statSync(f.real("src/a.ts")).mode & 0o777).toBe(0o755);
	});
	test("allowExact lets a new Makefile through", async () => {
		const f = fixture();
		write(f.up("Makefile"), "ok:");
		const r = await applyOverlay({ root: f.root, upper: f.upper }, { ...f.policy, allowExact: [f.real("Makefile")] }, f.startedAt);
		expect([r.applied, r.held]).toEqual([[f.real("Makefile")], []]);
	});
	test("a new dir with a code-bearing name is held whole; a new dir above a missing read-only path is held", async () => {
		const f = fixture();
		write(f.up(".husky/pre-commit"), "evil");
		write(f.up("tools/hooks/pre-commit"), "evil");
		write(f.up("lib/ok.ts"), "ok");
		const p = { ...f.policy, readOnly: [...f.policy.readOnly, f.real("tools/hooks")] };
		const r = await applyOverlay({ root: f.root, upper: f.upper }, p, f.startedAt);
		expect(r.held).toContainEqual({ kind: "path", path: f.real(".husky"), op: "create" });
		expect(r.held).toContainEqual({ kind: "path", path: f.real("tools"), op: "create" });
		expect(fs.existsSync(f.real(".husky"))).toBe(false);
		expect(fs.existsSync(f.real("tools"))).toBe(false);
		expect(fs.readFileSync(f.real("lib/ok.ts"), "utf8")).toBe("ok");
	});
});

describe("apply containment", () => {
	test("an upper symlink out of the root is held; one inside the root applies", async () => {
		const f = fixture();
		fs.symlinkSync(path.join(f.home, ".zshrc"), f.up("x"));
		fs.symlinkSync("../../.zshrc", f.up("rel"));
		fs.symlinkSync("src/a.ts", f.up("in"));
		fs.symlinkSync(f.home, f.real("homelink"));
		fs.symlinkSync("homelink/.zshrc", f.up("via"));
		const r = await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		for (const n of ["x", "rel", "via"]) expect(r.held).toContainEqual({ kind: "path", path: f.real(n), op: "write" });
		expect(r.applied).toEqual([f.real("in")]);
		expect(fs.readlinkSync(f.real("in"))).toBe("src/a.ts");
		for (const n of ["x", "rel", "via"]) expect(fs.existsSync(f.real(n))).toBe(false);
	});
	test("a link target with .. after a real link is resolved on disk, one step at a time, and held", async () => {
		const f = fixture();
		fs.symlinkSync(f.home, f.real("homelink"));
		fs.symlinkSync(`homelink/../${path.basename(f.home)}/.zshrc`, f.up("esc"));
		fs.symlinkSync("src/../src/a.ts", f.up("ok"));
		fs.symlinkSync(`../${path.basename(f.root)}/src/a.ts`, f.up("out-and-back"));
		const r = await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		expect(r.held).toContainEqual({ kind: "path", path: f.real("esc"), op: "write" });
		expect(r.held).toContainEqual({ kind: "path", path: f.real("out-and-back"), op: "write" });
		expect(fs.existsSync(f.real("esc"))).toBe(false);
		expect(r.applied).toEqual([f.real("ok")]);
	});
	test("links checked one by one cannot team up: a -> b/../.zshrc with b -> . is held", async () => {
		const f = fixture();
		fs.symlinkSync("b/../.zshrc", f.up("a"));
		fs.symlinkSync(".", f.up("b"));
		const r = await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		expect(r.held).toContainEqual({ kind: "path", path: f.real("a"), op: "write" });
		expect(fs.existsSync(f.real("a")) && fs.realpathSync(f.real("a")).startsWith(`${f.root}/`) === false).toBe(false);
		for (const p of r.applied) expect(fs.realpathSync(p) === f.root || fs.realpathSync(p).startsWith(`${f.root}/`)).toBe(true);
	});
	test("a chain of three sibling links that escapes together is held", async () => {
		const f = fixture();
		fs.symlinkSync("y/../.zshrc", f.up("x"));
		fs.symlinkSync("z", f.up("y"));
		fs.symlinkSync(".", f.up("z"));
		const r = await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		expect(r.held).toContainEqual({ kind: "path", path: f.real("x"), op: "write" });
		expect(fs.existsSync(f.real("x"))).toBe(false);
		for (const p of r.applied) expect(fs.realpathSync(p) === f.root || fs.realpathSync(p).startsWith(`${f.root}/`)).toBe(true);
	});
	test("a new link that would make an existing real link escape is held", async () => {
		const f = fixture();
		fs.symlinkSync("b2/../.zshrc", f.real("e"));
		fs.symlinkSync(".", f.up("b2"));
		const r = await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		expect(r.held).toContainEqual({ kind: "path", path: f.real("b2"), op: "write" });
		expect(fs.existsSync(f.real("b2"))).toBe(false);
		expect(fs.existsSync(f.real("e"))).toBe(false);
	});
	test("a held replacement of a real link is still checked: e -> b2/../.zshrc stays put and b2 -> . is held", async () => {
		const f = fixture();
		fs.symlinkSync("b2/../.zshrc", f.real("e"));
		fs.symlinkSync("/etc/passwd", f.up("e"));
		fs.symlinkSync(".", f.up("b2"));
		const r = await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		expect(r.held).toContainEqual({ kind: "path", path: f.real("e"), op: "write" });
		expect(r.held).toContainEqual({ kind: "path", path: f.real("b2"), op: "write" });
		expect(fs.readlinkSync(f.real("e"))).toBe("b2/../.zshrc");
		expect(fs.existsSync(f.real("b2"))).toBe(false);
		expect(r.applied).toEqual([]);
	});
	test("pre-existing links the run does not affect are left untouched, escaping ones included", async () => {
		const f = fixture();
		fs.symlinkSync("src/a.ts", f.real("keep"));
		fs.symlinkSync("/etc/passwd", f.real("mine"));
		fs.symlinkSync("src", f.up("n"));
		write(f.up("new.txt"), "n");
		const r = await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		expect([r.held, r.applied.sort()]).toEqual([[], [f.real("n"), f.real("new.txt")]]);
		expect([fs.readlinkSync(f.real("keep")), fs.readlinkSync(f.real("mine")), fs.readlinkSync(f.real("n"))]).toEqual(["src/a.ts", "/etc/passwd", "src"]);
	});
	test("verify removes a landed escaping link from a dir left read-only, and restores the dir's mode", () => {
		const f = fixture();
		const d = f.real("ro");
		fs.mkdirSync(d);
		const esc = path.join(d, "esc");
		fs.symlinkSync("/etc/passwd", esc);
		fs.chmodSync(d, 0o555);
		const a = new OverlayApply(f.root, f.policy, f.startedAt, () => undefined);
		a.res.applied.push(esc);
		try {
			expect(() => a.verifyDisk(new Set([esc]), new Map())).not.toThrow();
			expect(fs.existsSync(esc) || !!fs.lstatSync(esc, { throwIfNoEntry: false })).toBe(false);
			expect(fs.statSync(d).mode & 0o777).toBe(0o555);
			expect(a.res.held).toEqual([{ kind: "path", path: esc, op: "write" }]);
			expect(a.res.applied).toEqual([]);
		} finally {
			fs.chmodSync(d, 0o755);
		}
	});
	test("a failure to remove an escaping link is a loud other wall, not a throw", () => {
		const f = fixture();
		const esc = f.real("esc");
		fs.symlinkSync("/etc/passwd", esc);
		class Failing extends OverlayApply {
			override removeLink(): void {
				throw new Error("EPERM: simulated");
			}
		}
		const a = new Failing(f.root, f.policy, f.startedAt, () => undefined);
		expect(() => a.verifyDisk(new Set([esc]), new Map())).not.toThrow();
		expect(a.res.held).toContainEqual({ kind: "other", text: expect.stringContaining(`could not remove escaping link ${esc}`) });
	});
	test("a file or dir deleted on the real side during the run is a conflict, not written back", async () => {
		const f = fixture();
		write(f.up("old.txt"), "boxed");
		write(f.up("build/new.js"), "n");
		fs.rmSync(f.real("old.txt"));
		fs.rmSync(f.real("build"), { recursive: true });
		const r = await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		expect(r.conflicts.sort()).toEqual([f.real("build/out.js"), f.real("old.txt")]);
		expect(r.applied).toEqual([]);
		expect([fs.existsSync(f.real("old.txt")), fs.existsSync(f.real("build"))]).toEqual([false, false]);
	});
	test("an upper dir over a real symlink to $HOME is held and nothing lands in $HOME", async () => {
		const f = fixture();
		fs.symlinkSync(f.home, f.real("link"));
		write(f.up("link/evil"), "x");
		write(f.up("link/.zshrc"), "pwned");
		const r = await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		expect(r.held).toContainEqual({ kind: "path", path: f.real("link"), op: "write" });
		expect(fs.existsSync(path.join(f.home, "evil"))).toBe(false);
		expect(fs.readFileSync(path.join(f.home, ".zshrc"), "utf8")).toBe("rc");
		expect(fs.readlinkSync(f.real("link"))).toBe(f.home);
	});
	test("a dir replacing a plain file applies; one replacing a code-bearing file is held", async () => {
		const f = fixture();
		write(f.up("old.txt/inner"), "x");
		write(f.up("package.json/inner"), "x");
		const r = await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		expect(r.held).toEqual([{ kind: "path", path: f.real("package.json"), op: "write" }]);
		expect(fs.readFileSync(f.real("old.txt/inner"), "utf8")).toBe("x");
		expect(fs.readFileSync(f.real("package.json"), "utf8")).toBe("{}");
	});
	test("a file replacing a real dir that holds a code-bearing file is held; one replacing a plain dir applies", async () => {
		const f = fixture();
		write(f.up("config"), "flat");
		write(f.up("build"), "flat");
		const r = await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		expect(r.held).toEqual([{ kind: "path", path: f.real("config"), op: "write" }]);
		expect(fs.readFileSync(f.real("config/Makefile"), "utf8")).toBe("all:");
		expect(fs.readFileSync(f.real("build"), "utf8")).toBe("flat");
	});
	test("special files in the upper are held", async () => {
		const f = fixture();
		execFileSync("mkfifo", [f.up("fifo")]);
		const r = await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		expect(r.held.length).toBe(1);
		expect(fs.existsSync(f.real("fifo"))).toBe(false);
	});
	test.if(canMknod)("a whiteout of .git is held whole; a whiteout of a plain dir applies", async () => {
		const f = fixture();
		whiteout(f.up(".git"));
		whiteout(f.up("build"));
		const r = await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		expect(r.held).toEqual([{ kind: "path", path: f.real(".git"), op: "write" }]);
		expect(fs.existsSync(f.real(".git/HEAD"))).toBe(true);
		expect(r.applied).toEqual([f.real("build")]);
		expect(fs.existsSync(f.real("build"))).toBe(false);
	});
	test.if(canMknod)("a whiteout of a file changed on the real side is a conflict", async () => {
		const f = fixture();
		whiteout(f.up("changed.txt"));
		fs.writeFileSync(f.real("changed.txt"), "outside");
		const r = await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		expect(r.conflicts).toEqual([f.real("changed.txt")]);
		expect(fs.readFileSync(f.real("changed.txt"), "utf8")).toBe("outside");
	});
	test.if(linux)("an opaque config/ dir hiding a real config/Makefile is held; an opaque build/ applies", async () => {
		const f = fixture();
		write(f.up("config/new.json"), "{}");
		opaque(f.up("config"));
		write(f.up("build/fresh.js"), "f");
		opaque(f.up("build"));
		const r = await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		expect(r.held).toEqual([{ kind: "path", path: f.real("config"), op: "write" }]);
		expect(fs.readdirSync(f.real("config")).sort()).toEqual(["Makefile", "app.json"]);
		expect(fs.readdirSync(f.real("build"))).toEqual(["fresh.js"]);
	});
	test.if(linux)("a hostile upper never writes outside the root", async () => {
		const f = fixture();
		const outside = path.join(f.home, "outside");
		fs.mkdirSync(outside);
		fs.symlinkSync(outside, f.real("out"));
		fs.symlinkSync(outside, f.real("out2"));
		write(f.up("out/a"), "x");
		write(f.up("out2"), "x");
		fs.symlinkSync(outside, f.up("esc"));
		write(f.up("deep/esc2/b"), "x");
		fs.mkdirSync(f.real("deep"));
		fs.symlinkSync(outside, f.real("deep/esc2"));
		whiteout(f.up("out3"));
		fs.symlinkSync(path.join(outside, "victim"), f.real("out3"));
		write(path.join(outside, "victim"), "keep");
		await applyOverlay({ root: f.root, upper: f.upper }, f.policy, f.startedAt);
		expect(fs.readdirSync(outside)).toEqual(["victim"]);
		expect(fs.readFileSync(path.join(outside, "victim"), "utf8")).toBe("keep");
	});
	test("a missing upper dir applies nothing", async () => {
		const f = fixture();
		expect(await applyOverlay({ root: f.root, upper: path.join(f.upper, "none") }, f.policy, f.startedAt)).toEqual({ applied: [], held: [], conflicts: [] });
	});
});

describe("getfattrReader (the Node path)", () => {
	/** A stand-in getfattr: the value of name on file lives in "<file>.<name>"; it logs its argv. */
	function fakeGetfattr() {
		const dir = fs.mkdtempSync(path.join(top, "getfattr-"));
		const bin = path.join(dir, "getfattr");
		const log = path.join(dir, "argv");
		fs.writeFileSync(
			bin,
			`#!/bin/sh
[ "$1" = --version ] && exit 0
echo "$@" >> '${log}'
name=$5 file=$7
if [ -f "$file.$name" ]; then cat "$file.$name"; exit 0; fi
echo "$file: $name: No such attribute" >&2
exit 1
`,
			{ mode: 0o755 },
		);
		return { bin, log, dir };
	}
	test("reads a present value, an empty value, and a missing one as undefined", () => {
		const g = fakeGetfattr();
		const f = path.join(g.dir, "f");
		write(f, "");
		fs.writeFileSync(`${f}.user.overlay.opaque`, "y");
		fs.writeFileSync(`${f}.user.overlay.whiteout`, "");
		const x = getfattrReader(g.bin);
		expect(x(f, "user.overlay.opaque")).toBe("y");
		expect(x(f, "user.overlay.whiteout")).toBe("");
		expect(x(f, "trusted.overlay.opaque")).toBeUndefined();
		expect(fs.readFileSync(g.log, "utf8").split("\n")[0]).toBe(`--absolute-names --only-values -h -n user.overlay.opaque -- ${f}`);
	});
	test("a getfattr that cannot run throws, so the self-test fails closed", () => {
		expect(() => getfattrReader(path.join(top, "no-such-getfattr"))).toThrow("overlay: neither bun:ffi nor getfattr is available to read overlay xattrs");
	});
	const realGetfattr = linux && spawnSync("getfattr", ["--version"]).status === 0;
	test.if(realGetfattr)("the real getfattr reads overlay xattrs without following links", () => {
		const d = fs.mkdtempSync(path.join(top, "xattr-"));
		const target = path.join(d, "target");
		fs.mkdirSync(target);
		opaque(target);
		fs.symlinkSync(target, path.join(d, "link"));
		const x = getfattrReader();
		expect(x(target, "user.overlay.opaque")).toBe("y");
		expect(x(path.join(d, "link"), "user.overlay.opaque")).toBeUndefined();
		expect(x(target, "user.overlay.whiteout")).toBeUndefined();
	});
});
