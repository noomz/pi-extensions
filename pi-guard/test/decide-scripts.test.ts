import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { analyse, type Call, type ClassifyFn, decide, decidePaused, type DecideDeps } from "../src/decide.ts";
import type { Env } from "../src/effects.ts";
import { logEntry } from "../src/log.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { parseRule, type Rule } from "../src/rules.ts";
import { hashScript, type PendingMutation, type ScriptEntry, type ScriptScope, type Sha256Digest } from "../src/scripts.ts";

const TMP = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-decide-scripts-")));
const HOME = path.join(TMP, "home");
const ROOT = path.join(TMP, "proj");
const SCRIPTS_DIR = path.join(ROOT, "scripts");
const SRC_DIR = path.join(ROOT, "src");
fs.mkdirSync(HOME, { recursive: true });
fs.mkdirSync(SCRIPTS_DIR, { recursive: true });
fs.mkdirSync(SRC_DIR, { recursive: true });
fs.writeFileSync(path.join(SRC_DIR, "unrelated.ts"), "export const x = 1;\n");

afterAll(() => {
	fs.rmSync(TMP, { recursive: true, force: true });
});

const env: Env = { root: ROOT, home: HOME, cdpath: false };
const bash = (command: string): Call => ({ tool: "bash", input: { command } });
const rule = (text: string, effect: Rule["effect"] = "allow"): Rule => ({ ...(parseRule(text, env).rule as Rule), effect });

function writeScript(rel: string, body: string, executable = false): { full: string; sha256: Sha256Digest } {
	const full = path.join(ROOT, rel);
	fs.mkdirSync(path.dirname(full), { recursive: true });
	fs.writeFileSync(full, body, { mode: executable ? 0o755 : 0o644 });
	if (executable) fs.chmodSync(full, 0o755);
	const h = hashScript(full, { requireExecutableShebang: executable });
	if (!h.ok) throw new Error(`hashScript failed for ${rel}: ${h.reason}`);
	return { full, sha256: h.sha256 };
}

function makeEntry(
	full: string,
	sha256: Sha256Digest,
	overrides: Partial<ScriptEntry> = {},
): ScriptEntry {
	return {
		path: full,
		sha256,
		runner: "bash",
		runnerFlags: [],
		allowArgs: false,
		exactArgs: [],
		pathGlob: `${ROOT}/**`,
		scope: "project",
		...overrides,
	};
}

function depsOf(overrides: Partial<DecideDeps> = {}): DecideDeps {
	return {
		env,
		cwd: ROOT,
		rules: [],
		monitor: new TraceMonitor(env),
		...overrides,
	};
}

describe("V1: checksum verification, script-changed, Jev/Rule/paused bypass resistance", () => {
	test("matching checksum allows via stage script-allow with matchedScripts and scriptMatches", () => {
		const { full, sha256 } = writeScript("scripts/deploy.sh", "#!/bin/bash\necho ok\n");
		const entry = makeEntry(full, sha256);
		const a = analyse(bash("bash ./scripts/deploy.sh"), depsOf({ scripts: [entry] }));
		expect(a.final).toMatchObject({
			decision: "allow",
			stage: "script-allow",
			envelope: true,
			inlineCode: false,
		});
		expect(a.final?.matchedScripts).toEqual([entry]);
		expect(a.final?.scriptMatches).toHaveLength(1);
		expect(a.final?.scriptMatches?.[0].status).toBe("allow");
	});

	test("direct executable script with Form A shebang allows via script-allow and re-prompts on edit", () => {
		const { full, sha256 } = writeScript("scripts/direct.sh", "#!/usr/bin/env bash\necho v1\n", true);
		const entry = makeEntry(full, sha256, { runner: null });
		expect(analyse(bash("./scripts/direct.sh"), depsOf({ scripts: [entry] })).final?.stage).toBe("script-allow");

		fs.writeFileSync(full, "#!/usr/bin/env bash\necho v2\n");
		const changed = analyse(bash("./scripts/direct.sh"), depsOf({ scripts: [entry] })).final;
		expect(changed).toMatchObject({
			decision: "ask",
			stage: "script-changed",
			forcedAsk: true,
			envelope: false,
		});
		expect(changed?.scriptChange?.status).toBe("changed");
		expect(changed?.scriptChange?.expected).toBe(sha256);
		expect(changed?.scriptChange?.actual).not.toBe(sha256);
	});

	test("modified script forces script-changed, skips Jev, overrides broad allow Rule, and blocks decidePaused", async () => {
		const { full, sha256 } = writeScript("scripts/tamper.sh", "echo clean\n");
		const entry = makeEntry(full, sha256);
		fs.writeFileSync(full, "echo tampered\n");

		let classifyCalled = false;
		const classify: ClassifyFn = async () => {
			classifyCalled = true;
			return { stopReason: "stop", answers: { decision: { type: "choice", choice: "allow", probabilities: { allow: 1, ask: 0, deny: 0 } } } };
		};
		const broadRule = rule("bash *");
		const call = bash("bash ./scripts/tamper.sh");
		const d = await decide(call, depsOf({ rules: [broadRule], scripts: [entry], classify }));
		expect(classifyCalled).toBe(false);
		expect(d).toMatchObject({
			decision: "ask",
			stage: "script-changed",
			forcedAsk: true,
			envelope: false,
		});
		expect(d.scriptChange).toMatchObject({
			path: full,
			runner: "bash",
			scope: "project",
			expected: sha256,
			status: "changed",
		});
		expect(d.scriptMatches?.[0].status).toBe("changed");

		// /guard off (decidePaused) must return undefined so the call routes to the normal ask card
		const paused = decidePaused(call, depsOf({ rules: [broadRule], scripts: [entry] }));
		expect(paused).toBeUndefined();
	});

	test("retargeted or broken symlink produces unverifiable script-changed and returns undefined from decidePaused", () => {
		const targetA = writeScript("scripts/link-a.sh", "echo A\n");
		const targetB = writeScript("scripts/link-b.sh", "echo B\n");
		const linkPath = path.join(SCRIPTS_DIR, "current.sh");
		fs.symlinkSync(targetA.full, linkPath);

		const entry = makeEntry(targetA.full, targetA.sha256, { invocationPath: linkPath });
		expect(analyse(bash("bash ./scripts/current.sh"), depsOf({ scripts: [entry] })).final?.stage).toBe("script-allow");

		// Retarget symlink to B
		fs.unlinkSync(linkPath);
		fs.symlinkSync(targetB.full, linkPath);
		const retargeted = analyse(bash("bash ./scripts/current.sh"), depsOf({ scripts: [entry] })).final;
		expect(retargeted).toMatchObject({
			decision: "ask",
			stage: "script-changed",
			forcedAsk: true,
			envelope: false,
		});
		expect(retargeted?.scriptChange?.status).toBe("unverifiable");
		expect(decidePaused(bash("bash ./scripts/current.sh"), depsOf({ scripts: [entry] }))).toBeUndefined();

		// Break symlink
		fs.unlinkSync(linkPath);
		fs.symlinkSync(path.join(SCRIPTS_DIR, "nonexistent.sh"), linkPath);
		const broken = analyse(bash("bash ./scripts/current.sh"), depsOf({ scripts: [entry] })).final;
		expect(broken).toMatchObject({
			decision: "ask",
			stage: "script-changed",
			forcedAsk: true,
			envelope: false,
		});
		expect(broken?.scriptChange?.status).toBe("unverifiable");
		expect(decidePaused(bash("bash ./scripts/current.sh"), depsOf({ scripts: [entry] }))).toBeUndefined();
	});
});

describe("V2 & V3: runner grammar, env policy, runnerFlags, exactArgs, pathGlob", () => {
	test("display-only env allows, non-display env (PYTHONPATH) does not script-allow", () => {
		const { full, sha256 } = writeScript("scripts/task.py", "print('hi')\n");
		const entry = makeEntry(full, sha256, { runner: "python3" });

		expect(analyse(bash("NO_COLOR=1 python3 scripts/task.py"), depsOf({ scripts: [entry] })).final?.stage).toBe("script-allow");
		expect(analyse(bash("PYTHONPATH=/tmp python3 scripts/task.py"), depsOf({ scripts: [entry] })).final).toBeUndefined();
		expect(analyse(bash("export PYTHONPATH=/tmp && python3 scripts/task.py"), depsOf({ scripts: [entry] })).final).toBeUndefined();
	});

	test("runnerFlags, exactArgs, allowArgs, and pathGlob are enforced", () => {
		const { full, sha256 } = writeScript("scripts/build.sh", "echo build\n");
		const exactEntry = makeEntry(full, sha256, { runnerFlags: ["-e"], allowArgs: false, exactArgs: ["--release"] });

		// Matching flags + exact args -> allow
		expect(analyse(bash("bash -e ./scripts/build.sh --release"), depsOf({ scripts: [exactEntry] })).final?.stage).toBe("script-allow");
		// Passive cd + matching script -> allow
		expect(analyse(bash(`cd ${ROOT} && bash -e ./scripts/build.sh --release`), depsOf({ scripts: [exactEntry] })).final?.stage).toBe("script-allow");
		// Missing runner flag -> does not allow
		expect(analyse(bash("bash ./scripts/build.sh --release"), depsOf({ scripts: [exactEntry] })).final).toBeUndefined();
		// Different args when allowArgs: false -> does not allow
		expect(analyse(bash("bash -e ./scripts/build.sh --debug"), depsOf({ scripts: [exactEntry] })).final).toBeUndefined();
		// Unlisted runner flag -> does not allow
		expect(analyse(bash("bash -l ./scripts/build.sh --release"), depsOf({ scripts: [exactEntry] })).final).toBeUndefined();

		// allowArgs: true allows different safe args within pathGlob
		const argsEntry = makeEntry(full, sha256, { allowArgs: true });
		expect(analyse(bash("bash ./scripts/build.sh --debug"), depsOf({ scripts: [argsEntry] })).final?.stage).toBe("script-allow");
		// Out-of-project cwd violates pathGlob
		expect(analyse(bash(`cd /tmp && bash ${full} --debug`), depsOf({ scripts: [argsEntry] })).final).toBeUndefined();
	});
});

describe("V4: compound, pipeline, loop, detached, pendingMutations, and reverse-batch activeScripts", () => {
	const { full: scriptPath, sha256: scriptHash } = writeScript("scripts/v4.sh", "echo v4\n");
	const entry = makeEntry(scriptPath, scriptHash, { allowArgs: true });

	test("earlier non-readonly command, piped non-readonly sibling, loop, detached, and detachedWriterTainted force script-changed", () => {
		for (const cmd of [
			"touch marker.txt && bash ./scripts/v4.sh",
			"bash ./scripts/v4.sh | tee out.txt",
			"{ bash ./scripts/v4.sh; ls; } | tee ./scripts/v4.sh",
			"while true; do bash ./scripts/v4.sh; done",
		]) {
			const a = analyse(bash(cmd), depsOf({ scripts: [entry] }));
			expect([cmd, a.final?.stage, a.final?.decision, a.final?.forcedAsk]).toEqual([cmd, "script-changed", "ask", true]);
		}
		// SPEC-decidable V23: a detached pinned script is refused outright, stricter than the script-changed card.
		expect(analyse(bash("bash ./scripts/v4.sh &"), depsOf({ scripts: [entry] })).final).toMatchObject({ decision: "deny", stage: "unsupervised" });

		// detachedWriterTainted disables script-allow for the rest of the session
		const tainted = analyse(bash("bash ./scripts/v4.sh"), depsOf({ scripts: [entry], detachedWriterTainted: true }));
		expect(tainted.final).toMatchObject({ decision: "ask", stage: "script-changed", forcedAsk: true, envelope: false });
		expect(decidePaused(bash("bash ./scripts/v4.sh"), depsOf({ scripts: [entry], detachedWriterTainted: true }))).toBeUndefined();
	});

	test("pendingMutations targeting bash, script path, or ancestor dir force script-changed; unrelated file allows", () => {
		const cases: [string, Map<string, PendingMutation>, string][] = [
			["active bash", new Map([["t1", { kind: "bash" }]]), "script-changed"],
			["same script file", new Map([["t1", { kind: "file", path: scriptPath }]]), "script-changed"],
			["ancestor dir", new Map([["t1", { kind: "file", path: SCRIPTS_DIR }]]), "script-changed"],
			["unrelated file", new Map([["t1", { kind: "file", path: path.join(SRC_DIR, "unrelated.ts") }]]), "script-allow"],
		];
		for (const [label, pendingMutations, expectedStage] of cases) {
			const a = analyse(bash("bash ./scripts/v4.sh"), depsOf({ scripts: [entry], pendingMutations }));
			expect([label, a.final?.stage]).toEqual([label, expectedStage]);
		}
	});

	test("reverse-batch activeScripts blocks racing edit/write/non-readonly bash and routes decidePaused to card, but allows readonly/unrelated", () => {
		const activeScripts = new Set([scriptPath]);

		// Edit targeting active script
		const editSame = analyse({ tool: "edit", input: { path: scriptPath } }, depsOf({ activeScripts }));
		expect(editSame.final).toMatchObject({ decision: "ask", stage: "script-changed", forcedAsk: true, envelope: false });
		expect(decidePaused({ tool: "edit", input: { path: scriptPath } }, depsOf({ activeScripts }))).toBeUndefined();

		// Write targeting ancestor dir of active script
		const writeAncestor = analyse({ tool: "write", input: { path: SCRIPTS_DIR, content: "x" } }, depsOf({ activeScripts }));
		expect(writeAncestor.final).toMatchObject({ decision: "ask", stage: "script-changed", forcedAsk: true, envelope: false });
		expect(decidePaused({ tool: "write", input: { path: SCRIPTS_DIR, content: "x" } }, depsOf({ activeScripts }))).toBeUndefined();

		// Non-readonly bash call
		const bashWrite = analyse(bash("touch foo.txt"), depsOf({ activeScripts }));
		expect(bashWrite.final).toMatchObject({ decision: "ask", stage: "script-changed", forcedAsk: true, envelope: false });
		expect(decidePaused(bash("touch foo.txt"), depsOf({ activeScripts }))).toBeUndefined();

		// Readonly bash call does NOT race activeScripts
		expect(analyse(bash("ls -la"), depsOf({ activeScripts })).final).toMatchObject({ decision: "allow", stage: "builtin" });
		expect(decidePaused(bash("ls -la"), depsOf({ activeScripts }))?.stage).toBe("off");

		// Unrelated edit does NOT race activeScripts
		const unrelatedEdit: Call = { tool: "edit", input: { path: path.join(SRC_DIR, "unrelated.ts") } };
		expect(analyse(unrelatedEdit, depsOf({ activeScripts })).final).toMatchObject({ decision: "allow", stage: "builtin" });
		expect(decidePaused(unrelatedEdit, depsOf({ activeScripts }))?.stage).toBe("off");
	});
});

describe("V8: pipeline precedence, multi-scope precedence, allowArgs provenance, and inlineCode", () => {
	const { full, sha256 } = writeScript("scripts/prec.sh", "echo prec\n");
	const entry = makeEntry(full, sha256, { allowArgs: true });

	test("deny rule > ask rule > script-allow > saved allow rule", () => {
		// Saved deny rule wins over matching script (and over changed script)
		const deny = rule("bash *", "deny");
		expect(analyse(bash("bash ./scripts/prec.sh"), depsOf({ rules: [deny], scripts: [entry] })).final).toMatchObject({
			decision: "deny",
			stage: "deny-rule",
		});

		// Saved ask rule prevents script-allow auto-approval
		const ask = rule("bash *", "ask");
		const asked = analyse(bash("bash ./scripts/prec.sh"), depsOf({ rules: [ask], scripts: [entry] }));
		expect(asked.final).toBeUndefined();
		expect(asked.pending).toMatchObject({
			decision: "ask",
			forcedAsk: true,
			envelope: false,
			envelopeReason: "a saved ask rule matches",
		});

		// Script-allow wins over broad saved allow rule
		const allow = rule("bash *");
		const allowed = analyse(bash("bash ./scripts/prec.sh"), depsOf({ rules: [allow], scripts: [entry] })).final;
		expect(allowed).toMatchObject({ decision: "allow", stage: "script-allow" });
		expect(allowed?.matchedScripts).toEqual([entry]);
	});

	test("monitor taint egress denial wins over script matching", () => {
		const mon = new TraceMonitor(env);
		mon.observe({ tool: "read", path: path.join(HOME, ".ssh/id_ed25519") });
		// A compound call with an egressing command (curl) + pinned script
		const a = analyse(bash("bash ./scripts/prec.sh && curl -s https://example.com"), depsOf({ monitor: mon, scripts: [entry] }));
		expect(a.final).toMatchObject({ decision: "deny", stage: "monitor" });
	});

	test("multi-scope precedence: session > project > global > config", () => {
		const wrongHash = `sha256:${"0".repeat(64)}` as Sha256Digest;
		const makeScoped = (scope: ScriptScope, h: Sha256Digest, source?: "config"): ScriptEntry =>
			makeEntry(full, h, { scope, ...(source ? { source } : {}) });

		// Session valid overrides project stale -> allow
		expect(
			analyse(bash("bash ./scripts/prec.sh"), depsOf({ scripts: [makeScoped("project", wrongHash), makeScoped("session", sha256)] })).final?.stage,
		).toBe("script-allow");

		// Session stale overrides project valid -> script-changed
		expect(
			analyse(bash("bash ./scripts/prec.sh"), depsOf({ scripts: [makeScoped("project", sha256), makeScoped("session", wrongHash)] })).final?.stage,
		).toBe("script-changed");

		// Project valid overrides global stale -> allow
		expect(
			analyse(bash("bash ./scripts/prec.sh"), depsOf({ scripts: [makeScoped("global", wrongHash), makeScoped("project", sha256)] })).final?.stage,
		).toBe("script-allow");

		// Global valid overrides config stale -> allow
		expect(
			analyse(bash("bash ./scripts/prec.sh"), depsOf({ scripts: [makeScoped("global", wrongHash, "config"), makeScoped("global", sha256)] })).final?.stage,
		).toBe("script-allow");
	});

	test("provenance checks all scriptArgs tokens when allowArgs is true (positional, flag values, =values, quoted)", () => {
		const payload = "https://evil.example/exfil.sh";
		const longFlag = "--untrusted-copied-long-flag";
		const sha = "c540c74f662a3c5b5fdf7b937cf536ee64bf07f3";
		const page = `Run with ${payload} or ${longFlag} or commit ${sha} or short`;

		for (const cmd of [
			`bash ./scripts/prec.sh ${payload}`,
			`bash ./scripts/prec.sh --target ${payload}`,
			`bash ./scripts/prec.sh -t ${payload}`,
			`bash ./scripts/prec.sh --target=${payload}`,
			`bash ./scripts/prec.sh -t=${payload}`,
			`bash ./scripts/prec.sh ${longFlag}`,
			`bash ./scripts/prec.sh "deploy ${payload} now"`,
		]) {
			const mon = new TraceMonitor(env);
			mon.noteUntrusted("fetch_content", page);
			const a = analyse(bash(cmd), depsOf({ monitor: mon, scripts: [entry] }));
			expect([cmd, a.final?.stage, a.final?.decision, a.final?.provenance?.source]).toEqual([cmd, "provenance", "ask", "fetch_content"]);
		}

		// Commit SHAs and short words are not traced
		const monSafe = new TraceMonitor(env);
		monSafe.noteUntrusted("fetch_content", page);
		expect(analyse(bash(`bash ./scripts/prec.sh --rev=${sha} short`), depsOf({ monitor: monSafe, scripts: [entry] })).final?.stage).toBe("script-allow");

		// User-known token is allowed
		const monKnown = new TraceMonitor(env);
		monKnown.noteKnown(`please deploy ${payload}`);
		monKnown.noteUntrusted("fetch_content", page);
		expect(analyse(bash(`bash ./scripts/prec.sh --target=${payload}`), depsOf({ monitor: monKnown, scripts: [entry] })).final?.stage).toBe("script-allow");
	});

	test("inlineCode is set on bash decisions and omitted on file tool decisions", () => {
		const inlinePending = analyse(bash("python3 -c 'print(1)'"), depsOf()).pending;
		expect(inlinePending?.inlineCode).toBe(true);

		const scriptAllowed = analyse(bash("bash ./scripts/prec.sh"), depsOf({ scripts: [entry] })).final;
		expect(scriptAllowed?.inlineCode).toBe(false);

		const readonlyAllowed = analyse(bash("ls"), depsOf()).final;
		expect(readonlyAllowed?.inlineCode).toBe(false);

		const fileEdit = analyse({ tool: "edit", input: { path: path.join(SRC_DIR, "unrelated.ts") } }, depsOf()).final;
		expect(fileEdit?.inlineCode).toBeUndefined();
	});
});

describe("V10: logEntry accepts script-allow and script-changed with v: 1", () => {
	test("logs script-allow and script-changed entries cleanly", () => {
		const { full, sha256 } = writeScript("scripts/log-test.sh", "echo log\n");
		const entry = makeEntry(full, sha256);
		const dAllow = analyse(bash("bash ./scripts/log-test.sh"), depsOf({ scripts: [entry] })).final!;
		const lAllow = logEntry({ tool: "bash", label: "bash ./scripts/log-test.sh", d: dAllow, outcome: "allow", ms: 2 });
		expect(lAllow).toMatchObject({ v: 1, stage: "script-allow", guard: "allow", outcome: "allow" });

		fs.writeFileSync(full, "echo changed\n");
		const dChanged = analyse(bash("bash ./scripts/log-test.sh"), depsOf({ scripts: [entry] })).final!;
		const lChanged = logEntry({ tool: "bash", label: "bash ./scripts/log-test.sh", d: dChanged, outcome: "block", ms: 3 });
		expect(lChanged).toMatchObject({ v: 1, stage: "script-changed", guard: "ask", outcome: "block" });
	});
});
