/**
 * Writes test/fixtures/harddeny-base.json, the hard-deny verdict at a base commit for every bash command in the bench
 * corpus and the test files. harddeny-base.test.ts compares today's verdicts with it, so that test needs no git
 * history. Regenerate only to move the base on purpose, from the package directory:
 *
 *   bun test/harddeny-base.gen.ts [commit]
 *
 * The commit (9126456 by default) must be in local history. The fixture records which commit it came from.
 */
import { execSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type * as harddeny from "../src/harddeny.ts";
import type * as parse from "../src/parse.ts";
import type * as remote from "../src/remote.ts";

export const FIXTURE = path.join(import.meta.dir, "fixtures", "harddeny-base.json");
export const env = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
export type Mods = { parse: typeof parse; harddeny: typeof harddeny; remote: typeof remote };
export interface Fixture {
	base: string;
	verdicts: [command: string, reason: string | null][];
}

/** The hard-deny verdict decide.ts gives a bash call, from the local command and then each ssh script. */
export function hardDeny(m: Mods, command: string): string | null {
	const parsed = m.parse.parseCommand(command, env.root, env);
	const why = m.harddeny.hardDenyBash(command, parsed, env);
	if (why) return why;
	for (const r of m.remote.bashSubjects(parsed).remotes) {
		const rwhy = m.harddeny.hardDenyBash(r.script, r.parsed, m.remote.REMOTE_ENV);
		if (rwhy) return `on ${r.host}: ${rwhy}`;
	}
	return null;
}

/** Command-like string literals in a test file. */
function literals(file: string): string[] {
	const out: string[] = [];
	for (const m of fs.readFileSync(file, "utf8").matchAll(/(["'`])((?:\\.|(?!\1).)*)\1/g)) {
		let s = m[2];
		if (m[1] !== "`") {
			try {
				s = JSON.parse(`"${m[1] === "'" ? s.replace(/\\'/g, "'").replace(/"/g, '\\"') : s}"`);
			} catch {
				continue;
			}
		}
		if (/^[a-zA-Z.\/~_]/.test(s) && s.includes(" ") && s.length < 300 && !s.includes("${")) out.push(s);
	}
	return out;
}

/** Lookups no corpus line or test held when the fixture was made, recorded so their move is pinned. */
const EXTRA = ["command -v mkfs", "command -v rm -rf /"];

if (import.meta.main) {
	const base = process.argv[2] ?? "9126456";
	const pkg = path.resolve(import.meta.dir, "..");
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-base-"));
	try {
		// From the repo root, since git archive in a subdirectory keeps only paths under it.
		const top = execSync("git rev-parse --show-toplevel", { cwd: pkg, encoding: "utf8" }).trim();
		execSync(`git archive ${base}:pi-guard | tar -x -C ${JSON.stringify(dir)}`, { cwd: top });
		// The old sources import sh-syntax, so they get this package's node_modules.
		fs.symlinkSync(path.join(pkg, "node_modules"), path.join(dir, "node_modules"));
		const mods: Mods = {
			parse: await import(path.join(dir, "src", "parse.ts")),
			harddeny: await import(path.join(dir, "src", "harddeny.ts")),
			remote: await import(path.join(dir, "src", "remote.ts")),
		};
		const all = new Set(EXTRA);
		for (const line of fs.readFileSync(path.join(pkg, "bench", "corpus.jsonl"), "utf8").trim().split("\n")) {
			const o = JSON.parse(line);
			if (o.tool === "bash") all.add(o.input.command);
		}
		for (const t of [path.join(dir, "test"), path.join(pkg, "test")]) {
			for (const f of fs.readdirSync(t)) if (f.endsWith(".ts")) for (const s of literals(path.join(t, f))) all.add(s);
		}
		const verdicts = [...all].sort().map((c) => [c, hardDeny(mods, c)]);
		fs.mkdirSync(path.dirname(FIXTURE), { recursive: true });
		fs.writeFileSync(FIXTURE, `{\n"base": ${JSON.stringify(base)},\n"verdicts": [\n${verdicts.map((v) => JSON.stringify(v)).join(",\n")}\n]\n}\n`);
		console.log(`${verdicts.length} verdicts from ${base} in ${FIXTURE}`);
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
}
