import { afterAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ensureScratch, MKTEMP, type Run, scratchEnv } from "../src/box/scratch.ts";

const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "box-scratch-")));
afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
let n = 0;

/** A fake hdiutil and device table: "attach" makes the mount point report device 2. */
function fake(o: { mounted?: boolean; attach?: "ok" | "busy-but-mounted" | "fail"; create?: "ok" | "fail" } = {}) {
	const dir = path.join(top, `c${n++}`);
	const mount = path.join(dir, "mnt");
	const image = path.join(dir, "img", "scratch.sparseimage");
	let isMounted = o.mounted ?? false;
	const calls: string[][] = [];
	const hdiutil: Run = async (_cmd, args) => {
		calls.push(args);
		if (args[0] === "create") {
			if (o.create === "fail") return { code: 1, out: "hdiutil: create failed - no space" };
			fs.writeFileSync(args.at(-1) as string, "img");
			return { code: 0, out: "" };
		}
		if (o.attach === "fail") return { code: 1, out: "hdiutil: attach failed - not recognized" };
		isMounted = true;
		return o.attach === "busy-but-mounted" ? { code: 1, out: "hdiutil: attach failed - Resource busy" } : { code: 0, out: "" };
	};
	const devOf = (p: string) => (!fs.existsSync(p) ? undefined : p === mount && isMounted ? 2 : 1);
	return { dir, mount, image, calls, opts: { image, mount, sizeGb: 20, hdiutil, devOf } };
}

describe("ensureScratch", () => {
	test("creates the image, attaches it and lays out w/tmp, w/cache and bin/mktemp", async () => {
		const f = fake();
		const s = await ensureScratch(f.opts);
		expect(f.calls.map((c) => c[0])).toEqual(["create", "attach"]);
		expect(fs.existsSync(f.image)).toBe(true);
		expect(s).toEqual({ mount: f.mount, dev: 2, writable: path.join(f.mount, "w"), tmp: path.join(f.mount, "w/tmp"), cache: path.join(f.mount, "w/cache"), bin: path.join(f.mount, "bin") });
		for (const d of [s.tmp, s.cache, s.bin]) expect(fs.statSync(d).isDirectory()).toBe(true);
		expect(fs.readFileSync(path.join(s.bin, "mktemp"), "utf8")).toBe(MKTEMP);
		expect(fs.statSync(path.join(s.bin, "mktemp")).mode & 0o777).toBe(0o755);
	});

	test("a second call reuses the mounted volume: no attach, same result, TMPDIR kept", async () => {
		const f = fake();
		const a = await ensureScratch(f.opts);
		fs.writeFileSync(path.join(a.tmp, "keep"), "x");
		const b = await ensureScratch(f.opts);
		expect(b).toEqual(a);
		expect(f.calls.filter((c) => c[0] === "attach")).toHaveLength(1);
		expect(fs.existsSync(path.join(a.tmp, "keep"))).toBe(true);
	});

	test("the session that attaches empties TMPDIR and keeps the caches", async () => {
		const f = fake();
		for (const [d, name] of [["w/tmp", "old"], ["w/cache/go-build", "c"]]) {
			fs.mkdirSync(path.join(f.mount, d), { recursive: true });
			fs.writeFileSync(path.join(f.mount, d, name), "x");
		}
		fs.mkdirSync(path.dirname(f.image), { recursive: true });
		fs.writeFileSync(f.image, "img");
		const s = await ensureScratch(f.opts);
		expect(f.calls.map((c) => c[0])).toEqual(["attach"]);
		expect(fs.readdirSync(s.tmp)).toEqual([]);
		expect(fs.existsSync(path.join(s.cache, "go-build/c"))).toBe(true);
	});

	test("an attach that loses the race to another session still returns the mounted volume", async () => {
		const f = fake({ attach: "busy-but-mounted" });
		fs.mkdirSync(path.dirname(f.image), { recursive: true });
		fs.writeFileSync(f.image, "img");
		fs.mkdirSync(path.join(f.mount, "w/tmp"), { recursive: true });
		fs.writeFileSync(path.join(f.mount, "w/tmp/theirs"), "x");
		const s = await ensureScratch(f.opts);
		expect(s.dev).toBe(2);
		// The other session attached it, so its TMPDIR stays.
		expect(fs.existsSync(path.join(s.tmp, "theirs"))).toBe(true);
	});

	test("an attach that fails rejects with hdiutil's words", async () => {
		const f = fake({ attach: "fail" });
		await expect(ensureScratch(f.opts)).rejects.toThrow("not recognized");
	});

	test("a create that fails rejects and leaves no image", async () => {
		const f = fake({ create: "fail" });
		await expect(ensureScratch(f.opts)).rejects.toThrow("no space");
		expect(fs.existsSync(f.image)).toBe(false);
	});

	test("a changed mktemp stand-in is put back", async () => {
		const f = fake({ mounted: true });
		const s = await ensureScratch(f.opts);
		fs.writeFileSync(path.join(s.bin, "mktemp"), "evil");
		await ensureScratch(f.opts);
		expect(fs.readFileSync(path.join(s.bin, "mktemp"), "utf8")).toBe(MKTEMP);
	});

	test("scratchEnv points TMPDIR and the caches under the mount", async () => {
		const f = fake({ mounted: true });
		const env = scratchEnv(await ensureScratch(f.opts));
		expect(env.TMPDIR).toBe(path.join(f.mount, "w/tmp") + "/");
		expect(env.GOCACHE).toBe(path.join(f.mount, "w/cache/go-build"));
	});
});

describe.if(process.platform === "darwin")("the mktemp stand-in", () => {
	const bin = path.join(top, "bin");
	fs.mkdirSync(bin, { recursive: true });
	fs.writeFileSync(path.join(bin, "mktemp"), MKTEMP, { mode: 0o755 });
	const tmp = fs.realpathSync(fs.mkdtempSync(path.join(top, "t-")));
	const mk = (...args: string[]) => execFileSync("/bin/sh", ["-c", 'PATH="$B:$PATH" mktemp "$@"', "sh", ...args], { env: { B: bin, PATH: "/usr/bin:/bin", TMPDIR: `${tmp}/` }, encoding: "utf8" }).trim();
	test("mktemp -d goes to TMPDIR", () => expect(path.dirname(mk("-d"))).toBe(tmp));
	test("mktemp -t prefix goes to TMPDIR", () => expect(path.dirname(mk("-t", "x"))).toBe(tmp));
	test("an absolute template is left alone", () => expect(path.dirname(mk(path.join(top, "abs.XXXX")))).toBe(top));
});
