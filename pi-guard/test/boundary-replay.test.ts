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
/** b28-replay on its fixture: its --rows file goes through the same output guard. */
const run_b28 = (...args: string[]) => {
	const r = Bun.spawnSync(["bun", "bench/b28-replay.ts", ...args, "test/fixtures/b28-session.jsonl"], { cwd: PKG, env: { ...process.env, HOME: home }, stdout: "pipe", stderr: "pipe" });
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
	// Codex review 2, C16:
	// - curl https://h2.example > /home/dev/out/config: host h2.example and folder /home/dev/out, both crossed: 2
	// - cat .env, which failed: a secret read, a session card in a failed run: 1
	// - edit /home/dev/notes/a.md: folder /home/dev/notes, from the path: 1
	// - write ~/.zshrc: never written, no card: 0
	// Total 9. Pass 2 sets standing to those keys; folder, host, door and machine may all be standing, and every call
	// repeats exactly, so only the secret read (never standing) asks again: 1.
	expect(r.out).toContain("boundary-session calls 10 pass1 9 pass2 1\n");
	expect(r.out).toContain("all sessions 1 pass1 9 pass2 1\n");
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
	expect(rows).toHaveLength(11);
	expect(rows[1].split("\t").slice(4, 9)).toEqual(["box", "observed", "folder:/home/dev/.tart/vms/x", "1", "0"]);
	expect(rows[7].split("\t").slice(5, 9)).toEqual(["predicted", "host:h2.example:443, folder:/home/dev/out", "2", "0"]);
	expect(rows[9].split("\t").slice(2, 9)).toEqual(["edit", "edit /home/dev/notes/a.md", "auto", "predicted", "folder:/home/dev/notes", "1", "0"]);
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

test.if(process.platform === "darwin")("Codex review 2, C14: the /System/Volumes/Data spelling of a repository path is refused", () => {
	const out = `/System/Volumes/Data${fs.realpathSync(PKG)}/tables-c14`;
	const r = run("--folder", repo, "--out", out, FIXTURE);
	expect([r.code, r.out]).toEqual([2, ""]);
	expect(fs.existsSync(path.join(PKG, "tables-c14"))).toBe(false);
	const rows = run_b28("--dry", "--rows", `${out}/rows.jsonl`);
	expect([rows.code, rows.out]).toEqual([2, ""]);
	expect(fs.existsSync(path.join(PKG, "tables-c14"))).toBe(false);
});

test("Codex review 2, C14: an existing TSV symlink in an allowed folder is replaced, never followed into the repository", () => {
	const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-bnd-c14-"));
	const victim = path.join(PKG, "src/bnd-c14.tsv");
	const present = path.join(PKG, "bench/results/private/bnd-c14-present.tsv");
	fs.mkdirSync(path.dirname(present), { recursive: true });
	fs.writeFileSync(present, "keep\n");
	try {
		// A dangling link (a write would create its target) and a link to an existing file (a write would overwrite it).
		fs.symlinkSync(victim, path.join(tmp, "boundary-session.tsv"));
		const ok = run("--folder", repo, "--out", tmp, FIXTURE);
		expect(ok.code).toBe(0);
		expect(fs.existsSync(victim)).toBe(false);
		expect(fs.lstatSync(path.join(tmp, "boundary-session.tsv")).isFile()).toBe(true);
		fs.rmSync(path.join(tmp, "boundary-session.tsv"));
		fs.symlinkSync(present, path.join(tmp, "boundary-session.tsv"));
		expect(run("--folder", repo, "--out", tmp, FIXTURE).code).toBe(0);
		expect(fs.readFileSync(present, "utf8")).toBe("keep\n");
		expect(fs.lstatSync(path.join(tmp, "boundary-session.tsv")).isFile()).toBe(true);
		// No temp file is left behind.
		expect(fs.readdirSync(tmp)).toEqual(["boundary-session.tsv"]);
		// b28's --rows file too.
		const rowsLink = path.join(tmp, "rows.jsonl");
		fs.symlinkSync(victim, rowsLink);
		expect(run_b28("--dry", "--rows", rowsLink).code).toBe(0);
		expect(fs.existsSync(victim)).toBe(false);
		expect(fs.lstatSync(rowsLink).isFile()).toBe(true);
	} finally {
		fs.rmSync(victim, { force: true });
		fs.rmSync(present, { force: true });
		fs.rmSync(tmp, { recursive: true, force: true });
	}
});
