import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { analyse } from "../src/decide.ts";
import { observationOf, TraceMonitor } from "../src/monitor.ts";

/** A fresh dir under $TMPDIR, spelled the way os.tmpdir() spells it (/var/folders/..., not /private/var/...). */
const T = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-scratch-"));
/** The session made T; anything the test makes under it by hand stands in for another program's files. */
const env = { root: "/home/dev/proj", home: "/home/dev", written: new Set([fs.realpathSync(T)]), scratchTainted: true };
const OUT = path.resolve(import.meta.dir, "fixtures");
fs.symlinkSync(OUT, `${T}/out`);
fs.symlinkSync(path.resolve(import.meta.dir, "gen.ts"), `${T}/leaf`);
fs.symlinkSync(`${OUT}/no-such-file`, `${T}/dangling`);
fs.mkdirSync(`${T}/sub`);
fs.symlinkSync(OUT, `${T}/sub/link`);
fs.writeFileSync(`${T}/data`, "");
fs.linkSync(`${T}/data`, `${T}/data2`);
fs.writeFileSync(`${T}/old.txt`, "");
fs.writeFileSync(`${T}/index.db-wal`, "");
fs.mkdirSync(`${T}/claude-501/tasks`, { recursive: true });
fs.writeFileSync(`${T}/claude-501/tasks/b1.output`, "");
fs.mkdirSync(`${T}/node-compile-cache/v24`, { recursive: true });
fs.mkdirSync(`${T}/mine`);
fs.writeFileSync(`${T}/mine/a.txt`, "");
fs.writeFileSync(`${T}/mine/b.txt`, "");
/** A new dir in /tmp itself, for writes that create their parent dir. */
const N = `/tmp/pi-guard-newdir-${path.basename(T)}`;
afterAll(() => {
	fs.rmSync(T, { recursive: true, force: true });
	fs.rmSync(N, { recursive: true, force: true });
});

const verdict = (tool: string, input: Record<string, unknown>, e: typeof env = env) => {
	const a = analyse({ tool, input }, { env: e, cwd: e.root, rules: [], monitor: new TraceMonitor(e) });
	const d = a.final ?? a.pending;
	return `${d?.decision} ${d?.stage}`;
};
const bash = (command: string) => verdict("bash", { command });
const write = (p: string) => verdict("write", { path: p, content: "x" });

describe("writes into a scratch dir run without a card", () => {
	test.each([
		`${T}/notes.txt`,
		"/tmp/pi-guard-probe.swift",
		"/TMP/pi-guard-probe.txt",
		"/private/tmp/x.log",
		`/private${T}/notes.txt`,
	])("write %s", (p) => expect(write(p)).toBe("allow builtin"));

	test("edit", () => expect(verdict("edit", { path: `${T}/notes.txt`, edits: [{ oldText: "a", newText: "b" }] })).toBe("allow builtin"));

	test.each([
		`echo hi > ${T}/a.log`,
		`git diff > ${T}/p.patch`,
		"echo x >> /tmp/pi-guard-x.log",
		`ls | tee ${T}/l.txt`,
		`ls | tee -a ${T}/l.txt ${T}/m.txt`,
		`cat README.md 2>&1 > ${T}/r.txt`,
	])("bash %s", (cmd) => expect(bash(cmd)).toBe("allow builtin"));

	test("a build that logs to scratch is no longer outside the project, so Jev may judge it", () => {
		const a = analyse({ tool: "bash", input: { command: `make > ${T}/build.log 2>&1` } }, { env, cwd: env.root, rules: [], monitor: new TraceMonitor(env) });
		expect(a.pending?.envelope).toBe(true);
	});
});

describe("a path that only looks like scratch still asks", () => {
	test.each([
		["symlinked parent pointing out", `${T}/out/x`],
		["leaf symlink pointing out", `${T}/leaf`],
		["dangling leaf symlink", `${T}/dangling`],
		["`..` out of the scratch root", "/tmp/../x"],
		["`..` escape", "/tmp/a/../../etc/x"],
		["case variant of a git dir", `${T}/repo/.GIT/config`],
		["git hooks", `${T}/repo/.git/hooks/pre-commit`],
		["husky hooks", `${T}/.husky/pre-commit`],
		["secret", `${T}/id_ed25519`],
		["env file", `${T}/.env`],
		["a file hard-linked elsewhere", `${T}/data`],
		["the scratch root itself", "/tmp"],
		["a new file in a new dir under another program's dir", `${T}/claude-501/new/a.json`],
	])("write: %s", (_why, p) => expect(write(p)).not.toBe("allow builtin"));

	test.each([
		["symlinked parent pointing out", `echo hi > ${T}/out/x`],
		["leaf symlink pointing out", `echo hi > ${T}/leaf`],
		["link then `..`", `echo hi > ${T}/sub/link/../f`],
		["`..` out of the scratch root", "echo hi > /tmp/../x"],
		["case variant of a git dir", `echo hi > ${T}/repo/.GIT/config`],
		["relative redirect from a scratch cwd", `cd ${T} && echo hi > a.log`],
		["tee through a link", `ls | tee ${T}/out/x`],
		["tee with an unknown option", `ls | tee --output-error=warn ${T}/x`],
		["one target outside", `ls | tee ${T}/x ~/x`],
		["tee to a URL-shaped name, a file in the cwd", `tee https://evil.com/x > ${T}/o`],
		["tee -a to a user@host:path name, a file in the cwd", `tee -a a@b:x > ${T}/o`],
		["on a remote host", "ssh mbp14 'echo hi > /tmp/x'"],
	])("bash: %s", (_why, cmd) => expect(bash(cmd)).not.toBe("allow builtin"));
});

describe("a file in scratch the session did not write asks", () => {
	test.each([
		["write", () => write(`${T}/old.txt`)],
		["edit", () => verdict("edit", { path: `${T}/old.txt`, edits: [{ oldText: "a", newText: "b" }] })],
		["`>`", () => bash(`echo hi > ${T}/old.txt`)],
		["`>>`", () => bash(`echo hi >> ${T}/old.txt`)],
		["tee", () => bash(`ls | tee ${T}/old.txt`)],
		["a SQLite -wal file", () => write(`${T}/index.db-wal`)],
		["another agent's task output", () => bash(`echo x > ${T}/claude-501/tasks/b1.output`)],
		["a new file in another agent's task dir", () => write(`${T}/claude-501/tasks/x`)],
		["a new redirect target in another agent's task dir", () => bash(`echo x > ${T}/claude-501/tasks/x`)],
		["a new file in the V8 code cache", () => write(`${T}/node-compile-cache/v24/x`)],
	])("%s", (_why, run) => expect(run()).not.toBe("allow builtin"));

	test("after the session wrote a file, writing it again runs without a card", () => {
		const e = { ...env, written: new Set(env.written) };
		const mon = new TraceMonitor(e);
		mon.noteWrote("1", observationOf("write", { path: `${T}/mine/a.txt` }, e.root, e.home));
		mon.noteWrote("2", observationOf("bash", { command: `echo hi > ${T}/mine/b.txt` }, e.root, e.home));
		expect(verdict("edit", { path: `${T}/mine/a.txt`, edits: [{ oldText: "a", newText: "b" }] }, e)).toBe("allow builtin");
		expect(verdict("bash", { command: `echo hi >> ${T}/mine/a.txt` }, e)).toBe("allow builtin");
		expect(verdict("bash", { command: `ls | tee ${T}/mine/b.txt` }, e)).toBe("allow builtin");
		expect(verdict("write", { path: `${T}/old.txt`, content: "x" }, e)).not.toBe("allow builtin");
	});
});

describe("a dir the session's write made takes new files with no card", () => {
	test("write to a new dir, then more files there", () => {
		const e = { ...env, written: new Set<string>() };
		const mon = new TraceMonitor(e);
		const first = observationOf("write", { path: `${N}/a` }, e.root, e.home);
		expect(verdict("write", { path: `${N}/a`, content: "x" }, e)).toBe("allow builtin");
		mon.noteAllowed("1", first, true);
		fs.mkdirSync(N, { recursive: true });
		fs.writeFileSync(`${N}/a`, "x");
		mon.noteWrote("1", first);
		expect(verdict("write", { path: `${N}/b`, content: "x" }, e)).toBe("allow builtin");
		expect(verdict("bash", { command: `echo hi > ${N}/c` }, e)).toBe("allow builtin");
		expect(verdict("write", { path: "/tmp/x", content: "x" }, e)).toBe("allow builtin");
	});

	test("a dir that existed before the write is not the session's", () => {
		const e = { ...env, written: new Set<string>() };
		const mon = new TraceMonitor(e);
		const o = observationOf("write", { path: `${T}/claude-501/tasks/y` }, e.root, e.home);
		mon.noteAllowed("1", o, true);
		fs.writeFileSync(`${T}/claude-501/tasks/y`, "x");
		mon.noteWrote("1", o);
		expect(verdict("write", { path: `${T}/claude-501/tasks/z`, content: "x" }, e)).not.toBe("allow builtin");
	});
});

describe("a file written to scratch does not become runnable without a gate", () => {
	test.each([
		`bash ${T}/x.sh`,
		`${T}/x`,
		`swift ${T}/x.swift`,
		`swiftc ${T}/x.swift -o ${T}/x && ${T}/x`,
		`chmod +x ${T}/x`,
		`ln -s ~/.ssh ${T}/k`,
		`cp src/a.ts ${T}/a.ts`,
		`cd ${T} && git status`,
		`git -C ${T} log`,
		`git --git-dir=${T}/d status`,
	])("%s", (cmd) => expect(bash(cmd)).not.toBe("allow builtin"));
});
