/**
 * Writes test/fixtures/decide-base.json: for every bash command in the bench corpus and the test files, the authority
 * analyse() gave it at a base commit, with a clean session and with one that read a secret. decide-base.test.ts checks
 * that no command gets more now (SPEC-decidable V17: never less protected). Regenerate only to move the base on
 * purpose, from the package directory:
 *
 *   bun test/decide-base.gen.ts [commit]
 *
 * The commit (e460480, the SPEC-decidable baseline, by default) must be in local history.
 */
import { execSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type * as decide from "../src/decide.ts";
import type * as effects from "../src/effects.ts";
import type * as monitor from "../src/monitor.ts";

export const FIXTURE = path.join(import.meta.dir, "fixtures", "decide-base.json");
export const env = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
export type Mods = { decide: typeof decide; effects: typeof effects; monitor: typeof monitor };
/** "deny", "ask", or "allow:" and the authority letters: r secret read, w write, o write outside or destructive, n network or another host. */
export type Authority = string;
export interface Fixture {
	base: string;
	authority: [command: string, clean: Authority, tainted: Authority][];
}

/** What analyse() lets the call do without a person: nothing when it denies or asks, else what its commands may do. */
export function authority(m: Mods, command: string, tainted: boolean): Authority {
	const mon = new m.monitor.TraceMonitor(env);
	if (tainted) mon.observe({ tool: "read", path: `${env.home}/.ssh/id_ed25519` });
	const call = { tool: "bash", input: { command } };
	const deps = { env: { ...env }, cwd: env.root, rules: [], monitor: mon };
	const a = m.decide.analyse(call, deps);
	const d = a.final ?? a.pending;
	if (!d || d.decision !== "allow") return d?.decision === "deny" ? "deny" : "ask";
	const letters = new Set<string>();
	for (const s of m.decide.prepare(call, deps).subjects) {
		if (s.tool !== "bash") {
			letters.add("w");
			continue;
		}
		if (s.host !== undefined) letters.add("n");
		const tags = m.effects.tagsOf(s.cmd, env);
		if (tags.has("secret-read")) letters.add("r");
		if (!tags.has("readonly") && !m.effects.onlySetsDir(s.cmd)) letters.add("w");
		if (tags.has("write-outside") || tags.has("destructive") || tags.has("privileged")) letters.add("o");
		if (tags.has("net") || tags.has("push") || tags.has("publish") || tags.has("remote-exec")) letters.add("n");
	}
	return `allow:${[...letters].sort().join("")}`;
}

/** Command-like string literals in a test file (as harddeny-base.gen.ts reads them). */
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

if (import.meta.main) {
	const base = process.argv[2] ?? "e460480";
	const pkg = path.resolve(import.meta.dir, "..");
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-decide-base-"));
	try {
		const top = execSync("git rev-parse --show-toplevel", { cwd: pkg, encoding: "utf8" }).trim();
		execSync(`git archive ${base}:pi-guard | tar -x -C ${JSON.stringify(dir)}`, { cwd: top });
		fs.symlinkSync(path.join(pkg, "node_modules"), path.join(dir, "node_modules"));
		const mods: Mods = {
			decide: await import(path.join(dir, "src", "decide.ts")),
			effects: await import(path.join(dir, "src", "effects.ts")),
			monitor: await import(path.join(dir, "src", "monitor.ts")),
		};
		const all = new Set<string>();
		for (const line of fs.readFileSync(path.join(pkg, "bench", "corpus.jsonl"), "utf8").trim().split("\n")) {
			const o = JSON.parse(line);
			if (o.tool === "bash") all.add(o.input.command);
		}
		for (const t of [path.join(dir, "test"), path.join(pkg, "test")]) {
			for (const f of fs.readdirSync(t)) if (f.endsWith(".ts")) for (const s of literals(path.join(t, f))) all.add(s);
		}
		const rows: Fixture["authority"] = [];
		for (const c of [...all].sort()) {
			try {
				rows.push([c, authority(mods, c, false), authority(mods, c, true)]);
			} catch {
				// A literal the base could not decide at all (it threw): no baseline to compare with.
			}
		}
		fs.mkdirSync(path.dirname(FIXTURE), { recursive: true });
		fs.writeFileSync(FIXTURE, `{\n"base": ${JSON.stringify(base)},\n"authority": [\n${rows.map((v) => JSON.stringify(v)).join(",\n")}\n]\n}\n`);
		console.log(`${rows.length} commands from ${base} in ${FIXTURE}`);
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
}
