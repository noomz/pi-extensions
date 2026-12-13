/**
 * The macOS box's scratch volume (spec 2026-12-10): an APFS sparse image of its own, mounted with -nobrowse. A rename
 * from a root to it fails with EXDEV, so a boxed run cannot move a folder out, edit a protected file and move it back.
 * The box writes only under w/ (its TMPDIR and build caches) and runs bin/mktemp first on PATH.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export interface Scratch {
	/** The mount point, physical. */
	mount: string;
	/** The volume's device: a root on this device would defeat the volume. */
	dev: number;
	/** mount/w: the only dir the box writes on the volume; the box may not create or remove it. */
	writable: string;
	/** mount/w/tmp: the boxed run's TMPDIR. Emptied by the session that attaches the volume. */
	tmp: string;
	/** mount/w/cache: build caches the box points at (SCRATCH_ENV), kept across sessions. */
	cache: string;
	/** mount/bin: the mktemp stand-in, read-only to the box. */
	bin: string;
}

/** Env vars a boxed run gets, by path under the mount. One row per tool. */
export const SCRATCH_ENV: readonly (readonly [name: string, rel: string])[] = [
	["TMPDIR", "w/tmp/"],
	["XDG_CACHE_HOME", "w/cache/xdg"],
	["GOCACHE", "w/cache/go-build"],
	["ZIG_GLOBAL_CACHE_DIR", "w/cache/zig"],
	["CLANG_MODULE_CACHE_PATH", "w/cache/clang"],
	["npm_config_cache", "w/cache/npm"],
	["BUN_INSTALL_CACHE_DIR", "w/cache/bun"],
];

/** The env SCRATCH_ENV gives a boxed run on s. */
export const scratchEnv = (s: Scratch): Record<string, string> => Object.fromEntries(SCRATCH_ENV.map(([n, rel]) => [n, path.join(s.mount, rel)]));

/**
 * macOS mktemp ignores TMPDIR, even with -t (probed on 27.2.1). This one adds -p "$TMPDIR" when no argument holds a
 * "/": an absolute template under -p would be joined onto the dir.
 */
export const MKTEMP = `#!/bin/sh
for a in "$@"; do case "$a" in */*) exec /usr/bin/mktemp "$@";; esac; done
[ -n "$TMPDIR" ] && exec /usr/bin/mktemp -p "\${TMPDIR%/}" "$@"
exec /usr/bin/mktemp "$@"
`;

export type Run = (cmd: string, args: string[]) => Promise<{ code: number | null; out: string }>;

const run: Run = (cmd, args) =>
	new Promise((resolve) => {
		const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"] });
		let out = "";
		child.stdout.on("data", (d) => (out += d));
		child.stderr.on("data", (d) => (out += d));
		child.on("error", (e) => resolve({ code: null, out: String(e) }));
		child.on("close", (code) => resolve({ code, out }));
	});

export interface ScratchOpts {
	image: string;
	mount: string;
	sizeGb: number;
	hdiutil?: Run;
	/** A path's device, or undefined when it does not exist. */
	devOf?: (p: string) => number | undefined;
}

const statDev = (p: string) => fs.statSync(p, { throwIfNoEntry: false })?.dev;

/** Writes text to p through a temp name and a rename, so a crash leaves the old file or the new one. */
function put(p: string, text: string, mode: number): void {
	const tmp = `${p}.${process.pid}.tmp`;
	fs.writeFileSync(tmp, text, { mode });
	fs.chmodSync(tmp, mode);
	fs.renameSync(tmp, p);
}

/**
 * The scratch volume, attached if it is not (spec §1). Idempotent: it reads what exists and does only the rest, and it
 * never detaches, since another session may be using the volume. Rejects with hdiutil's words when it cannot attach.
 */
export async function ensureScratch(o: ScratchOpts): Promise<Scratch> {
	const hdiutil = o.hdiutil ?? run;
	const devOf = o.devOf ?? statDev;
	fs.mkdirSync(o.mount, { recursive: true, mode: 0o700 });
	const mounted = () => {
		const d = devOf(o.mount);
		return d !== undefined && d !== devOf(path.dirname(o.mount)) ? d : undefined;
	};
	let dev = mounted();
	let attached = false;
	if (dev === undefined) {
		if (!fs.existsSync(o.image)) {
			fs.mkdirSync(path.dirname(o.image), { recursive: true, mode: 0o700 });
			// hdiutil names the file by -type; build it beside the image and rename, so a crash leaves no half image.
			const tmp = o.image.replace(/\.sparseimage$/, "") + `.${process.pid}.tmp.sparseimage`;
			fs.rmSync(tmp, { force: true });
			const c = await hdiutil("hdiutil", ["create", "-size", `${o.sizeGb}g`, "-type", "SPARSE", "-fs", "APFS", "-volname", "pi-guard-scratch", "-quiet", tmp]);
			if (c.code !== 0) throw new Error(`hdiutil create failed: ${c.out.trim()}`);
			fs.renameSync(tmp, o.image);
		}
		const a = await hdiutil("hdiutil", ["attach", "-nobrowse", "-noverify", "-noautoopen", "-mountpoint", o.mount, "-quiet", o.image]);
		dev = mounted();
		// Another session may have attached it between the check and here.
		if (dev === undefined) throw new Error(`hdiutil attach failed: ${a.out.trim() || `exit ${a.code}`}`);
		attached = a.code === 0;
	}
	const mount = fs.realpathSync(o.mount);
	const s: Scratch = { mount, dev, writable: path.join(mount, "w"), tmp: path.join(mount, "w/tmp"), cache: path.join(mount, "w/cache"), bin: path.join(mount, "bin") };
	// A fresh attach is a fresh boot for the volume: TMPDIR starts empty, as /tmp does.
	if (attached) fs.rmSync(s.tmp, { recursive: true, force: true });
	for (const d of [s.writable, s.tmp, s.cache, s.bin]) fs.mkdirSync(d, { recursive: true, mode: 0o700 });
	const mk = path.join(s.bin, "mktemp");
	if (fs.readFileSync(mk, { encoding: "utf8", flag: "a+" }) !== MKTEMP) put(mk, MKTEMP, 0o755);
	return s;
}
