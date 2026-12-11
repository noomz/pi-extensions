/**
 * Compiles proofs/Decide.dfy (with Rules.dfy and Glob.dfy) to JavaScript for
 * test/dafny.test.ts. Rebuilds when a .dfy file is newer than the output.
 * `bun run model:build` forces a rebuild. DAFNY overrides the binary.
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const PROOFS = path.resolve(import.meta.dir, "../../proofs");
// Inside the package, so require("bignumber.js") in the generated file resolves.
export const MODEL = path.join(import.meta.dir, "build", "model.cjs");
const DAFNY = process.env.DAFNY ?? path.join(os.homedir(), ".local/opt/dafny/dafny");

function stale(): boolean {
	if (!fs.existsSync(MODEL)) return true;
	const built = fs.statSync(MODEL).mtimeMs;
	return fs.readdirSync(PROOFS).some((f) => f.endsWith(".dfy") && fs.statSync(path.join(PROOFS, f)).mtimeMs > built);
}

export function buildModel(force = false): string {
	if (!force && !stale()) return MODEL;
	if (!fs.existsSync(DAFNY)) throw new Error(`dafny not found at ${DAFNY}: install Dafny 4.11 or set DAFNY; test/dafny.test.ts needs the compiled model`);
	const out = fs.mkdtempSync(path.join(os.tmpdir(), "pg-dafny-"));
	try {
		const r = spawnSync(DAFNY, ["translate", "js", "--no-verify", "--include-runtime", "--output", path.join(out, "model"), path.join(PROOFS, "Decide.dfy")], { encoding: "utf8" });
		if (r.status !== 0) throw new Error(`dafny translate failed (exit ${r.status}):\n${r.stdout}${r.stderr}`);
		const js = fs.readFileSync(path.join(out, "model.js"), "utf8");
		if (!/^let _dafny = /m.test(js)) throw new Error("dafny output defines no _dafny runtime; is --include-runtime missing?");
		fs.mkdirSync(path.dirname(MODEL), { recursive: true });
		const tmp = `${MODEL}.tmp-${process.pid}`;
		fs.writeFileSync(tmp, `${js}\nmodule.exports = { _dafny, Glob, Rules, Decide };\n`);
		fs.renameSync(tmp, MODEL);
	} finally {
		fs.rmSync(out, { recursive: true, force: true });
	}
	return MODEL;
}

if (import.meta.main) console.log(buildModel(true));
