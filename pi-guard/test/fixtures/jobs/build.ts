/**
 * T24 P3.2: builds a C fixture of test/fixtures/jobs into test/fixtures/jobs/.build (git-ignored), a folder no session's
 * box may write (tests keep their session folders and home under /private/tmp, which is scratch). Undefined: no compiler.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export const FIXTURE_BUILD = path.join(import.meta.dir, ".build");

export function buildFixture(name: string): string | undefined {
	if (process.platform !== "darwin") return undefined;
	const out = path.join(FIXTURE_BUILD, name);
	const src = path.join(import.meta.dir, `${name}.c`);
	try {
		if (fs.existsSync(out) && fs.statSync(out).mtimeMs >= fs.statSync(src).mtimeMs) return out;
		fs.mkdirSync(FIXTURE_BUILD, { recursive: true });
		execFileSync("/usr/bin/xcrun", ["clang", "-O2", "-o", `${out}.tmp`, src], { stdio: "ignore" });
		fs.renameSync(`${out}.tmp`, out);
		return out;
	} catch {
		return undefined;
	}
}
