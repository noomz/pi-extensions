import { expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const PKG = path.join(import.meta.dir, "..");
const FIXTURE = "test/fixtures/boundary-session.jsonl";
/** A fixture home, so nothing under the real home is read. */
const home = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-bnd-home-"));
/** The session folder: a repo outside every path the fixture's calls touch. */
const repo = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-bnd-repo-"));
fs.mkdirSync(path.join(repo, ".git"));
const run = (...args: string[]) => {
	const r = Bun.spawnSync(["bun", "bench/boundary-replay.ts", ...args], { cwd: PKG, env: { ...process.env, HOME: home }, stdout: "pipe", stderr: "pipe" });
	return { code: r.exitCode, out: r.stdout.toString(), err: r.stderr.toString() };
};

test("boundary-replay counts first and second pass cards for a session file", () => {
	const r = run("--folder", repo, FIXTURE);
	expect(r.code).toBe(0);
	// Pass 1, from this plan's KEEP table (src/boundary.ts) and cardsFor:
	// - the boxed cp's path wall outside the folder: folder ~/.tart/vms/x, a session card: 1
	// - curl https://h.example twice: host h.example, a session card, asked once: 1
	// - herdr pane list twice: a door, asked once per call: 2
	// - ssh vm1 ls: machine vm1, a session card: 1
	// Total 5. Pass 2 sets standing to those keys; folder, host, door and machine may all be standing, and every call
	// repeats exactly, so it shows no card: 0.
	expect(r.out).toContain("boundary-session calls 6 pass1 5 pass2 0\n");
	expect(r.out).toContain("all sessions 1 pass1 5 pass2 0\n");
});

test("stdout holds aggregate lines only, so it may go under bench/results", () => {
	const r = run("--folder", repo, FIXTURE);
	const lines = r.out.trimEnd().split("\n");
	expect(lines).toHaveLength(2);
	for (const l of lines) {
		expect(l).toMatch(/^(\S+ calls \d+|all sessions \d+) pass1 \d+ pass2 \d+$/);
		expect(l).not.toContain("h.example");
		expect(l).not.toContain("/home/dev");
	}
});

test("--out inside bench/results but outside bench/results/private is refused", () => {
	for (const out of ["bench/results/boundary-replay", "bench/results"]) {
		const before = fs.readdirSync(path.join(PKG, "bench/results")).sort();
		const r = run("--folder", repo, "--out", out, FIXTURE);
		expect(r.code).toBe(2);
		expect(r.out).toBe("");
		expect(fs.existsSync(path.join(PKG, "bench/results/boundary-replay"))).toBe(false);
		expect(fs.readdirSync(path.join(PKG, "bench/results")).sort()).toEqual(before);
	}

	const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-bnd-out-"));
	const ok = run("--folder", repo, "--out", tmp, FIXTURE);
	expect(ok.code).toBe(0);
	expect(fs.readdirSync(tmp)).toEqual(["boundary-session.tsv"]);
	const rows = fs.readFileSync(path.join(tmp, "boundary-session.tsv"), "utf8").trimEnd().split("\n");
	expect(rows[0]).toBe("session\ttime\ttool\tsummary\troute\tconfidence\tcrossings\tpass1\tpass2");
	expect(rows).toHaveLength(7);
	expect(rows[1].split("\t").slice(4, 9)).toEqual(["box", "observed", "folder:/home/dev/.tart/vms/x", "1", "0"]);
});

test("review F17: --out anywhere in the repository but bench/results/private is refused, symlinks and '..x' names included", () => {
	const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-bnd-f17-"));
	const link = path.join(tmp, "link");
	fs.symlinkSync(path.join(PKG, "src"), link);
	const refused = [".", "tables-f17", "../tables-f17", "bench/results/..x", "BENCH/Results/tables-f17", path.join(link, "tables-f17"), link];
	for (const out of refused) {
		const r = run("--folder", repo, "--out", out, FIXTURE);
		expect([out, r.code, r.out]).toEqual([out, 2, ""]);
	}
	for (const p of ["boundary-session.tsv", "tables-f17", "../tables-f17", "bench/results/..x", "bench/results/tables-f17", "src/tables-f17", "src/boundary-session.tsv"]) expect([p, fs.existsSync(path.join(PKG, p))]).toEqual([p, false]);
	const priv = path.join(PKG, "bench/results/private/..x-f17");
	try {
		const ok = run("--folder", repo, "--out", "bench/results/private/..x-f17", FIXTURE);
		expect(ok.code).toBe(0);
		expect(fs.readdirSync(priv)).toEqual(["boundary-session.tsv"]);
	} finally {
		fs.rmSync(priv, { recursive: true, force: true });
		fs.rmSync(tmp, { recursive: true, force: true });
	}
});
