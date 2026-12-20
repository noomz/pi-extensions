/**
 * SPEC-boundary I.door (T23, D3): the door binary, compiled from door/guard-door.c at session_start. The compiler is
 * found without the GUI install prompt /usr/bin/cc can raise (xcode-select -p first, then xcrun --find clang). The build
 * is content-addressed by the source, the compiler's version and the machine, and reused when present; a new one is
 * compiled under a temp name and renamed, so no half-written binary is ever at its final name. Never throws: no compiler
 * or a failed build leaves doors off for the session.
 */
import { execFile } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { DoorPlaces } from "./places.ts";

export type Runner = (cmd: string, args: string[]) => Promise<{ code: number; stdout: string; stderr: string }>;
export type Built = { ok: true; path: string; hash: string } | { ok: false; why: string };

export const DOOR_SOURCE = fileURLToPath(new URL("../../door/guard-door.c", import.meta.url));
export const NO_COMPILER = "no C compiler: xcode-select --install";

export const execRunner: Runner = (cmd, args) =>
	new Promise((resolve) =>
		execFile(cmd, args, { timeout: 60_000, maxBuffer: 1 << 20 }, (err, stdout, stderr) =>
			resolve({ code: err ? (typeof (err as { code?: unknown }).code === "number" ? ((err as { code: number }).code) : 1) : 0, stdout: String(stdout), stderr: String(stderr) }),
		),
	);

/** The clang to build with, or undefined. /usr/bin/cc is never run: without the tools it opens an install dialog. */
export async function findCompiler(run: Runner): Promise<string | undefined> {
	try {
		if ((await run("/usr/bin/xcode-select", ["-p"])).code !== 0) return undefined;
		const r = await run("/usr/bin/xcrun", ["--find", "clang"]);
		const p = r.stdout.trim();
		return r.code === 0 && path.isAbsolute(p) ? p : undefined;
	} catch {
		return undefined;
	}
}

const executable = (p: string) => {
	try {
		fs.accessSync(p, fs.constants.X_OK);
		return fs.statSync(p).isFile();
	} catch {
		return false;
	}
};

export async function buildDoor(places: Pick<DoorPlaces, "bin" | "log">, run: Runner = execRunner, o: { source?: string } = {}): Promise<Built> {
	const source = o.source ?? DOOR_SOURCE;
	let tmp: string | undefined;
	try {
		const clang = await findCompiler(run);
		if (!clang) return { ok: false, why: NO_COMPILER };
		const version = await run(clang, ["--version"]);
		const arch = await run("/usr/bin/uname", ["-m"]);
		// The toolchain's clang run by path finds no system headers without the SDK.
		const sdk = await run("/usr/bin/xcrun", ["--show-sdk-path"]);
		if (version.code !== 0 || arch.code !== 0 || sdk.code !== 0) return { ok: false, why: "the C compiler did not run" };
		const sysroot = sdk.stdout.trim();
		const hash = createHash("sha256").update(fs.readFileSync(source)).update("\0").update(version.stdout).update("\0").update(arch.stdout.trim()).update("\0").update(sysroot).digest("hex").slice(0, 16);
		const dir = path.join(places.bin, hash);
		const final = path.join(dir, "guard-door");
		if (executable(final)) return { ok: true, path: final, hash };
		fs.mkdirSync(dir, { recursive: true, mode: 0o755 });
		tmp = path.join(dir, `.guard-door-${randomBytes(4).toString("hex")}`);
		const r = await run(clang, ["-isysroot", sysroot, "-O2", "-Wall", `-DGUARD_DOOR_HASH="${hash}"`, "-o", tmp, source]);
		if (r.code !== 0 || !executable(tmp)) {
			try {
				fs.appendFileSync(places.log, `${new Date().toISOString()} build ${hash} failed (exit ${r.code})\n${r.stderr}\n`);
			} catch {}
			return { ok: false, why: `the door did not compile (see ${places.log})` };
		}
		fs.chmodSync(tmp, 0o755);
		fs.renameSync(tmp, final);
		tmp = undefined;
		return { ok: true, path: final, hash };
	} catch (e) {
		return { ok: false, why: `the door could not be built: ${e instanceof Error ? e.message : String(e)}` };
	} finally {
		if (tmp) fs.rmSync(tmp, { force: true });
	}
}
