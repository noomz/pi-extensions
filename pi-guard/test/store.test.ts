import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { analyse } from "../src/decide.ts";
import { type Env, physical } from "../src/effects.ts";
import { checkS3 } from "../src/harddeny.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { parseCommand } from "../src/parse.ts";
import { contains, matches, parseRule, type Rule, type Subject } from "../src/rules.ts";
import { extractScript, hashScript, matchScript, type ScriptCandidate } from "../src/scripts.ts";
import { type FsLike, generalise, RuleStore } from "../src/store.ts";

const env = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
const ROOT = env.root;

function memFs(init: Record<string, string> = {}): FsLike & { files: Record<string, string> } {
	const files = { ...init };
	return {
		files,
		readFile: (p) => files[p],
		readSnapshot: (p) => (p in files ? { exists: true, content: files[p] } : { exists: false }),
		writeFile: (p, d) => void (files[p] = d),
		deleteFile: (p) => void delete files[p],
	};
}
function mkStore(files: Record<string, string> = {}, trusted = true) {
	const fs = memFs(files);
	const store = new RuleStore({ env, globalDir: "/g", projectFile: `${ROOT}/.pi/pi-guard.json`, trusted: () => trusted, fs });
	store.load();
	return { store, fs };
}
const subj = (s: string, cwd = ROOT): Subject => ({ tool: "bash", cmd: parseCommand(s, cwd, env).commands.at(-1)! });

describe("generalise", () => {
	test("covers the approved call (S1) and is shown in full", () => {
		for (const c of ["pnpm test", "pnpm test --filter web", "git add notes", "npm run build -- --prod", "rm build/a.txt"]) {
			const s = subj(c);
			for (const scope of ["session", "project", "global"] as const) {
				const g = generalise(s, env, scope) as Rule;
				expect([c, scope, matches(g, s, env)]).toEqual([c, scope, true]);
			}
		}
	});
	test("dynamic and wrapped commands are not generalised", () => {
		expect(generalise(subj("cat $F"), env, "session")).toBeUndefined();
		expect(generalise(subj("sudo pnpm test"), env, "session")).toBeUndefined();
	});
	test("a commit or push approval cannot be generalised to another patch", () => {
		expect(generalise(subj("git push origin x"), env, "project")).toBeUndefined();
		expect(generalise(subj("git commit -m wip"), env, "project")).toBeUndefined();
		expect(generalise(subj("pnpm test"), env, "project")?.extraArgs).toBe(false);
	});
});

describe("save soundness S1-S4", () => {
	test("project save persists and reloads", () => {
		const { store, fs } = mkStore();
		const s = subj("pnpm test --filter web");
		const g = generalise(s, env, "project") as Rule;
		const res = store.save("project", g, g, s, "pnpm test --filter web");
		expect(res.ok).toBe(true);
		const again = new RuleStore({ env, globalDir: "/g", projectFile: `${ROOT}/.pi/pi-guard.json`, trusted: () => true, fs });
		again.load();
		expect(again.project.length).toBe(1);
		expect(matches(again.project[0].rule, subj("pnpm test"), env)).toBe(true);
	});

	test("an edited or moved rule is saved again at the time of the change", () => {
		const { store, fs } = mkStore({ "/g/rules.json": JSON.stringify({ rules: [{ rule: "pnpm test", scope: "global", savedAt: "2026-01-01T00:00:00.000Z" }] }) });
		const before = new Date().toISOString();
		expect(store.replace(store.global[0], parseRule("pnpm *", env).rule as Rule).ok).toBe(true);
		const saved = JSON.parse(fs.files["/g/rules.json"]).rules[0];
		expect(saved.savedAt >= before).toBe(true);
	});

	test("S1: rule that does not cover the approved call is rejected", () => {
		const { store } = mkStore();
		const r = parseRule("pnpm lint", env, { pathGlob: `${ROOT}/**` }).rule as Rule;
		expect(store.save("session", r, r, subj("pnpm test"), "pnpm test").reason).toContain("S1");
	});

	test("S2: rule wider than what was shown is rejected", () => {
		const { store } = mkStore();
		const s = subj("pnpm test");
		const shown = generalise(s, env, "project") as Rule;
		const wider: Rule = { ...shown, extraArgs: true };
		expect(contains(shown, wider)).toBe(false);
		expect(store.save("project", wider, shown, s, "pnpm test").reason).toContain("S2");
	});

	test("S3: hard-deny programs rejected; dangerous flag space narrowed", () => {
		expect(checkS3(parseRule("mkfs.ext4 *", env).rule as Rule, env).ok).toBe(false);
		expect(checkS3(parseRule("bash *", env).rule as Rule, env).ok).toBe(false);
		const rm = checkS3(parseRule("rm *", env).rule as Rule, env);
		expect(rm.narrowed).toBe(true);
		expect(rm.rule?.flags?.deny).toContain("-r");
		const rmProject = checkS3(parseRule("rm *", env, { pathGlob: `${ROOT}/**` }).rule as Rule, env);
		expect(rmProject.narrowed).toBeFalsy();
	});

	test("S3 is re-checked on load; bad entries warn and are skipped", () => {
		const { store } = mkStore({
			"/g/rules.json": JSON.stringify({ rules: ["dd *", "git status *", { program: "ls", oops: 1 }, 7, "rm *"] }),
		});
		expect(store.global.map((r) => r.rule.program)).toEqual(["git", "ls", "rm"]);
		expect(store.global[2].rule.flags?.deny).toContain("-r");
		const w = store.warnings.join("\n");
		expect(w).toContain("rejected");
		expect(w).toContain('unknown key "oops"');
		expect(w).toContain("narrowed");
	});

	test("S4: saving is append-only and deny rules keep precedence", () => {
		const { store } = mkStore({ "/g/rules.json": JSON.stringify({ rules: ["deny pnpm publish"] }) });
		const s = subj("pnpm build");
		const g = generalise({ ...s }, env, "global") as Rule;
		const before = store.all().length;
		const res = store.save("global", g, g, s, "pnpm build");
		expect(res.ok).toBe(true);
		expect(store.all().length).toBe(before + 1);
		expect(store.all().some((r) => r.rule.effect === "deny")).toBe(true);
		const d = analyse({ tool: "bash", input: { command: "pnpm publish" } }, { env, cwd: ROOT, rules: store.all().map((r) => r.rule), monitor: new TraceMonitor(env) });
		expect(d.final?.decision).toBe("deny");
	});

	test("project scope narrows to the project and requires trust", () => {
		const { store } = mkStore({}, false);
		const s = subj("pnpm test");
		const g = generalise(s, env, "project") as Rule;
		expect(store.save("project", g, g, s, "pnpm test").ok).toBe(false);
		expect(store.save("session", g, g, s, "pnpm test").ok).toBe(true);
	});

	test("untrusted project file is not read", () => {
		const { store } = mkStore({ [`${ROOT}/.pi/pi-guard.json`]: JSON.stringify({ rules: ["curl *"] }) }, false);
		expect(store.all().length).toBe(0);
		expect(store.warnings.join()).toContain("not trusted");
	});

	test("broken JSON gives a warning, not a crash", () => {
		const { store } = mkStore({ "/g/rules.json": "{ rules: [pnpm test" });
		expect(store.global.length).toBe(0);
		expect(store.warnings[0]).toContain("not valid JSON");
	});
});

describe("box grants and wall answers", () => {
	test("grants are exact absolute paths, kept per root", () => {
		const { store, fs } = mkStore();
		store.grantBoxWrite(ROOT, `${ROOT}/Makefile`);
		store.grantBoxWrite(ROOT, `${ROOT}/Makefile`);
		store.grantBoxWrite(ROOT, "Makefile");
		store.grantBoxWrite(ROOT, `${ROOT}/*.json`);
		store.grantBoxWrite("/other", "/other/Makefile");
		expect(store.boxGrants(ROOT)).toEqual([`${ROOT}/Makefile`]);
		expect(store.boxGrants("/other")).toEqual(["/other/Makefile"]);
		expect(JSON.parse(fs.files["/g/rules.json"]).box.grants).toEqual([{ root: ROOT, path: `${ROOT}/Makefile` }, { root: "/other", path: "/other/Makefile" }]);
	});
	test("answers count allows and denies per root and kind", () => {
		const { store } = mkStore();
		store.recordWallAnswer(ROOT, "makefile", true);
		store.recordWallAnswer(ROOT, "makefile", true);
		store.recordWallAnswer(ROOT, "makefile", false);
		store.recordWallAnswer("/other", "makefile", true);
		expect(store.wallHistory(ROOT, "makefile")).toEqual({ allows: 2, denies: 1 });
		expect(store.wallHistory(ROOT, ".git/hooks")).toEqual({ allows: 0, denies: 0 });
	});
	test("rule save keeps box key", () => {
		const { store, fs } = mkStore();
		store.grantBoxWrite(ROOT, `${ROOT}/Makefile`);
		store.recordWallAnswer(ROOT, "makefile", true);
		const s = subj("pnpm test");
		const g = generalise(s, env, "global") as Rule;
		expect(store.save("global", g, g, s, "pnpm test").ok).toBe(true);
		store.recordHits([store.global[0].rule]);
		const again = new RuleStore({ env, globalDir: "/g", projectFile: `${ROOT}/.pi/pi-guard.json`, trusted: () => true, fs });
		again.load();
		expect(again.global.length).toBe(1);
		expect(again.boxGrants(ROOT)).toEqual([`${ROOT}/Makefile`]);
		expect(again.wallHistory(ROOT, "makefile")).toEqual({ allows: 1, denies: 0 });
		const file = JSON.parse(fs.files["/g/rules.json"]);
		expect(file.version).toBe(1);
		expect(file.box).toEqual({ grants: [{ root: ROOT, path: `${ROOT}/Makefile` }], answers: [{ root: ROOT, kind: "makefile", allows: 1, denies: 0 }] });
	});
	test("load reads the box key leniently", () => {
		const { store } = mkStore({
			"/g/rules.json": JSON.stringify({ rules: [], box: { grants: [{ root: ROOT, path: "rel" }, { root: ROOT, path: `${ROOT}/go.mod` }, 7], answers: [{ root: ROOT, kind: "go.mod", allows: 2, denies: "x" }, { root: ROOT, kind: "makefile", allows: 1, denies: 0 }] } }),
		});
		expect(store.boxGrants(ROOT)).toEqual([`${ROOT}/go.mod`]);
		expect(store.wallHistory(ROOT, "makefile")).toEqual({ allows: 1, denies: 0 });
		expect(store.wallHistory(ROOT, "go.mod")).toEqual({ allows: 0, denies: 0 });
		const bare = mkStore({ "/g/rules.json": JSON.stringify(["pnpm test"]) }).store;
		expect(bare.global.length).toBe(1);
		expect(bare.boxGrants(ROOT)).toEqual([]);
	});
	test("a global rules file that does not parse is never overwritten by box writes", () => {
		const { store, fs } = mkStore({ "/g/rules.json": "{not json" });
		store.grantBoxWrite(ROOT, `${ROOT}/Makefile`);
		store.recordWallAnswer(ROOT, "makefile", true);
		expect(fs.files["/g/rules.json"]).toBe("{not json");
		expect(store.warnings.filter((w) => w.includes("sandbox")).length).toBe(1);
	});
	test("grants outside a root, on secrets or on guard paths are dropped before use", () => {
		const { store } = mkStore({
			"/g/rules.json": JSON.stringify({
				rules: [],
				box: {
					grants: [
						{ root: ROOT, path: "/home/dev/.ssh/authorized_keys" },
						{ root: "/home/dev", path: "/home/dev/.ssh/authorized_keys" },
						{ root: ROOT, path: `${ROOT}/.env` },
						{ root: ROOT, path: `${ROOT}/.pi/pi-guard.json` },
						{ root: ROOT, path: ROOT },
						{ root: ROOT, path: `${ROOT}/Makefile` },
					],
					answers: [],
				},
			}),
		});
		expect(store.boxGrants(ROOT)).toEqual([`${ROOT}/Makefile`]);
		expect(store.boxGrants("/home/dev")).toEqual([]);
		store.grantBoxWrite(ROOT, `${ROOT}/.env.local`);
		expect(store.boxGrants(ROOT)).toEqual([`${ROOT}/Makefile`]);
	});
});

describe("checksum-pinned scripts store (V5, V6, V7, V9, I.store)", () => {
	const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-store-scripts-"));
	const sRoot = path.join(tmpBase, "proj");
	const sHome = path.join(tmpBase, "home");
	const sScratch = path.join(tmpBase, "scratch");
	fs.mkdirSync(path.join(sRoot, "scripts"), { recursive: true });
	fs.mkdirSync(path.join(sHome, "bin"), { recursive: true });
	fs.mkdirSync(sScratch, { recursive: true });

	const physRoot = physical(sRoot)!;
	const physHome = physical(sHome)!;
	const sEnv: Env = {
		root: sRoot,
		home: sHome,
		scratch: [physical(sScratch) ?? sScratch],
		cdpath: false,
	};

	afterAll(() => {
		fs.rmSync(tmpBase, { recursive: true, force: true });
	});

	function writeScript(relOrAbs: string, content: string, mode?: number): string {
		const full = path.isAbsolute(relOrAbs) ? relOrAbs : path.join(sRoot, relOrAbs);
		fs.mkdirSync(path.dirname(full), { recursive: true });
		fs.writeFileSync(full, content);
		if (mode !== undefined) fs.chmodSync(full, mode);
		return physical(full)!;
	}

	function bashSubj(cmd: string, cwd = sRoot): Extract<Subject, { tool: "bash" }> {
		const parsed = parseCommand(cmd, cwd, sEnv);
		return { tool: "bash", cmd: parsed.commands.at(-1)! };
	}

	function candidateFor(cmd: string, opts: { allowArgs?: boolean; net?: boolean; pathGlob?: string; cwd?: string } = {}): { s: Extract<Subject, { tool: "bash" }>; cand: ScriptCandidate } {
		const s = bashSubj(cmd, opts.cwd ?? sRoot);
		const target = extractScript(s.cmd, sEnv);
		if (!target || !target.realPath) throw new Error(`expected extractable script for: ${cmd}`);
		const h = hashScript(target.realPath, { requireExecutableShebang: target.runner === null });
		if (!h.ok) throw new Error(`expected hashable script: ${h.reason}`);
		const cand: ScriptCandidate = {
			path: target.realPath,
			...(target.invocationPath !== target.realPath ? { invocationPath: target.invocationPath } : {}),
			sha256: h.sha256,
			runner: target.runner,
			runnerFlags: target.runnerFlags,
			allowArgs: opts.allowArgs ?? false,
			...(!opts.allowArgs ? { exactArgs: target.scriptArgs } : {}),
			...(opts.pathGlob !== undefined ? { pathGlob: opts.pathGlob } : {}),
			...(opts.net ? { net: true } : {}),
			bytes: h.bytes,
		};
		return { s, cand };
	}

	function mkScriptStore(files: Record<string, string> = {}, opts: { trusted?: boolean; configFile?: string; failWrite?: boolean } = {}) {
		const mem = memFs(files);
		const wrappedFs: FsLike = opts.failWrite
			? {
					readFile: mem.readFile,
					writeFile: () => {
						throw new Error("EACCES: read-only filesystem");
					},
				}
			: mem;
		let trusted = opts.trusted ?? true;
		const store = new RuleStore({
			env: sEnv,
			globalDir: "/g",
			projectFile: `${sRoot}/.pi/pi-guard.json`,
			trusted: () => trusted,
			fs: wrappedFs,
			configFile: opts.configFile ?? `${sHome}/.pi/agent/pi-guard.json`,
		});
		store.load();
		return { store, fs: mem, setTrusted: (v: boolean) => void (trusted = v) };
	}

	test("V6: project save persists root-relative path & invocationPath without pathGlob, reloads rebased", () => {
		const real = writeScript("scripts/deploy.sh", "echo deploy\n");
		const link = path.join(sRoot, "scripts", "deploy-link.sh");
		if (fs.existsSync(link)) fs.unlinkSync(link);
		fs.symlinkSync(real, link);

		const { store, fs: mem } = mkScriptStore();
		const { s, cand } = candidateFor("bash ./scripts/deploy-link.sh --env prod", { pathGlob: `${physRoot}/**` });
		const res = store.saveScript("project", cand, cand, s, "bash ./scripts/deploy-link.sh --env prod");
		expect(res.ok).toBe(true);
		expect(res.saved?.scope).toBe("project");
		expect(res.saved?.path).toBe(real);
		expect(res.saved?.invocationPath).toBe(path.posix.join(physRoot, "scripts/deploy-link.sh"));
		expect(res.saved?.pathGlob).toBe(`${physRoot}/**`);

		const onDisk = JSON.parse(mem.files[`${sRoot}/.pi/pi-guard.json`]);
		expect(onDisk.scripts).toHaveLength(1);
		expect(onDisk.scripts[0].path).toBe("scripts/deploy.sh");
		expect(onDisk.scripts[0].invocationPath).toBe("scripts/deploy-link.sh");
		expect(onDisk.scripts[0].pathGlob).toBeUndefined();
		expect(onDisk.scripts[0].scope).toBeUndefined();

		const reloaded = new RuleStore({
			env: sEnv,
			globalDir: "/g",
			projectFile: `${sRoot}/.pi/pi-guard.json`,
			trusted: () => true,
			fs: mem,
		});
		reloaded.load();
		expect(reloaded.warnings).toEqual([]);
		expect(reloaded.projectScripts).toHaveLength(1);
		expect(reloaded.projectScripts[0].path).toBe(real);
		expect(reloaded.projectScripts[0].invocationPath).toBe(path.posix.join(physRoot, "scripts/deploy-link.sh"));
		expect(reloaded.projectScripts[0].pathGlob).toBe(`${physRoot}/**`);
		expect(matchScript(s, reloaded.allScripts(), sEnv).status).toBe("allow");
	});

	test("V6: untrusted project refuses project saveScript with kind: policy and hides projectScripts", () => {
		const real = writeScript("scripts/untrusted.sh", "echo nope\n");
		const h = hashScript(real);
		if (!h.ok) throw new Error(h.reason);
		const projJson = JSON.stringify({
			version: 1,
			rules: [],
			scripts: [{ path: "scripts/untrusted.sh", sha256: h.sha256, runner: "bash", runnerFlags: [], allowArgs: false, exactArgs: [] }],
		});
		const { store } = mkScriptStore({ [`${sRoot}/.pi/pi-guard.json`]: projJson }, { trusted: false });
		expect(store.projectScripts).toEqual([]);
		expect(store.allScripts()).toEqual([]);
		expect(store.warnings.join("\n")).toContain("not trusted");

		const { s, cand } = candidateFor("bash ./scripts/untrusted.sh");
		const res = store.saveScript("project", cand, cand, s, "bash ./scripts/untrusted.sh");
		expect(res.ok).toBe(false);
		expect(res.kind).toBe("policy");
		expect(store.saveScript("session", cand, cand, s, "bash ./scripts/untrusted.sh").ok).toBe(true);
	});

	test("V6: global save persists canonical absolute path alongside rules and box", () => {
		const tool = writeScript(path.join(sHome, "bin", "tool.py"), "print('hi')\n");
		const { store, fs: mem } = mkScriptStore();
		store.grantBoxWrite(physRoot, `${physRoot}/Makefile`);
		const { s, cand } = candidateFor(`python3 ${tool}`);
		const res = store.saveScript("global", cand, cand, s, `python3 ${tool}`);
		expect(res.ok).toBe(true);

		const onDisk = JSON.parse(mem.files["/g/rules.json"]);
		expect(onDisk.box.grants).toEqual([{ root: physRoot, path: `${physRoot}/Makefile` }]);
		expect(onDisk.scripts).toHaveLength(1);
		expect(onDisk.scripts[0].path).toBe(tool);

		const reloaded = new RuleStore({
			env: sEnv,
			globalDir: "/g",
			projectFile: `${sRoot}/.pi/pi-guard.json`,
			trusted: () => true,
			fs: mem,
		});
		reloaded.load();
		expect(reloaded.globalScripts).toHaveLength(1);
		expect(reloaded.globalScripts[0].path).toBe(tool);
		expect(reloaded.boxGrants(physRoot)).toEqual([`${physRoot}/Makefile`]);
	});

	test("V5: saveScript classifies tampered/missing/ineligible as integrity and write failures as persist with rollback", () => {
		const target = writeScript("scripts/tamper.sh", "echo v1\n");
		const { s, cand } = candidateFor("bash ./scripts/tamper.sh");

		// Bytes change while card is open -> kind: "integrity"
		fs.writeFileSync(target, "echo evil\n");
		const { store } = mkScriptStore();
		const tampered = store.saveScript("project", cand, cand, s, "bash ./scripts/tamper.sh");
		expect(tampered.ok).toBe(false);
		expect(tampered.kind).toBe("integrity");
		expect(tampered.reason).toContain("changed");

		// Hard-linked file -> kind: "integrity"
		const hl = writeScript("scripts/hardlink.sh", "echo hl\n");
		const hl2 = path.join(sRoot, "scripts", "hardlink2.sh");
		const { s: hlSubj, cand: hlCand } = candidateFor("bash ./scripts/hardlink.sh");
		fs.linkSync(hl, hl2);
		const hlRes = store.saveScript("project", hlCand, hlCand, hlSubj, "bash ./scripts/hardlink.sh");
		expect(hlRes.ok).toBe(false);
		expect(hlRes.kind).toBe("integrity");
		expect(hlRes.reason).toContain("hard links");
		fs.unlinkSync(hl2);

		// Disk write error -> kind: "persist" and rollback (including session shadow)
		const okFile = writeScript("scripts/persist-fail.sh", "echo ok\n");
		const { s: pSubj, cand: pCand } = candidateFor("bash ./scripts/persist-fail.sh");
		const { store: failStore } = mkScriptStore({}, { failWrite: true });
		expect(failStore.saveScript("session", pCand, pCand, pSubj, "bash ./scripts/persist-fail.sh").ok).toBe(true);
		expect(failStore.sessionScripts).toHaveLength(1);

		const failRes = failStore.saveScript("project", pCand, pCand, pSubj, "bash ./scripts/persist-fail.sh");
		expect(failRes.ok).toBe(false);
		expect(failRes.kind).toBe("persist");
		expect(failStore.projectScripts).toHaveLength(0);
		expect(failStore.sessionScripts).toHaveLength(1);
		expect(failStore.sessionScripts[0].path).toBe(okFile);
	});

	test("V7: lenient load drops bad entries, retains missing pins, flags intra-scope duplicates as conflict, parses config", () => {
		const validHex = "a".repeat(64);
		const validHex2 = "b".repeat(64);
		const missingPath = path.posix.join(physRoot, "scripts/deleted.sh");
		const dupPath = writeScript("scripts/dup.sh", "echo dup\n");
		const dupHash = hashScript(dupPath);
		if (!dupHash.ok) throw new Error(dupHash.reason);
		const symDup = path.join(sRoot, "scripts", "dup-link.sh");
		if (fs.existsSync(symDup)) fs.unlinkSync(symDup);
		fs.symlinkSync(dupPath, symDup);

		const cfgScript = path.posix.join(physHome, "bin/cfg-tool.sh");
		const { store } = mkScriptStore({
			[`${sRoot}/.pi/pi-guard.json`]: JSON.stringify({
				version: 1,
				scripts: [
					// Valid pin whose file does not exist on disk -> retained (V7)
					{ path: "scripts/deleted.sh", sha256: `sha256:${validHex}`, runner: "bash", runnerFlags: [], allowArgs: false, exactArgs: [] },
					// Malformed & policy-violating entries -> dropped with warnings
					{ path: "../escape.sh", sha256: `sha256:${validHex}`, runner: "bash", runnerFlags: [], allowArgs: false },
					{ path: ".env", sha256: `sha256:${validHex}`, runner: "bash", runnerFlags: [], allowArgs: false },
					{ path: "scripts/badhash.sh", sha256: "sha256:nope", runner: "bash", runnerFlags: [], allowArgs: false },
					42,
					// Duplicate identity in same scope (one by path, one by symlink invocationPath to same path) -> both marked conflict: true
					{ path: "scripts/dup.sh", sha256: dupHash.sha256, runner: "bash", runnerFlags: [], allowArgs: false, exactArgs: [] },
					{ path: "scripts/dup.sh", invocationPath: "scripts/dup-link.sh", sha256: `sha256:${validHex2}`, runner: "bash", runnerFlags: [], allowArgs: false, exactArgs: [] },
				],
			}),
			"/g/rules.json": JSON.stringify({
				version: 1,
				rules: ["pnpm test"],
				scripts: "not-a-list",
				box: { grants: [{ root: physRoot, path: `${physRoot}/Makefile` }], answers: [] },
			}),
			[`${sHome}/.pi/agent/pi-guard.json`]: JSON.stringify({
				suggestScripts: false,
				scripts: [
					{ path: cfgScript, sha256: `sha256:${validHex}`, runner: "bash", runnerFlags: [], allowArgs: true },
				],
			}),
		});

		// Rules & box intact despite bad scripts key in global file
		expect(store.global).toHaveLength(1);
		expect(store.boxGrants(physRoot)).toEqual([`${physRoot}/Makefile`]);
		expect(store.warnings.join("\n")).toContain('"scripts" should be a list');

		// Missing pin retained in projectScripts
		const missingEntry = store.projectScripts.find((e) => e.path === missingPath);
		expect(missingEntry).toBeDefined();
		expect(missingEntry?.conflict).toBeUndefined();

		// Duplicate entries both marked conflict: true -> matchScript fails closed to unverifiable
		const dupEntries = store.projectScripts.filter((e) => e.path === dupPath);
		expect(dupEntries).toHaveLength(2);
		expect(dupEntries.every((e) => e.conflict === true)).toBe(true);
		expect(store.warnings.join("\n")).toContain("duplicate script entry");
		const m = matchScript(bashSubj("bash ./scripts/dup.sh"), store.allScripts(), sEnv);
		expect(m.status).toBe("unverifiable");

		// Config parsed suggestScripts and scripts even without rules key
		expect(store.settings.suggestScripts).toBe(false);
		expect(store.configScripts).toHaveLength(1);
		expect(store.configScripts[0].source).toBe("config");
		expect(store.configScripts[0].path).toBe(cfgScript);

		// Invalid suggestScripts warns and is ignored
		const { store: badCfg } = mkScriptStore({
			[`${sHome}/.pi/agent/pi-guard.json`]: JSON.stringify({ suggestScripts: "yes" }),
		});
		expect(badCfg.settings.suggestScripts).toBeUndefined();
		expect(badCfg.warnings.join("\n")).toContain('"suggestScripts" should be a boolean');
	});

	test("V9: saveScript enforces S2/S4, replaces conflicted pins, clears higher mutable shadows", () => {
		const f = writeScript("scripts/release.sh", "echo v1\n");
		const { s, cand } = candidateFor("bash ./scripts/release.sh --dry");

		const { store, fs: mem } = mkScriptStore({
			"/g/rules.json": JSON.stringify({ rules: ["deny bash *"] }),
		});

		// S2: wider candidate than shown is rejected with kind: integrity
		const wider: ScriptCandidate = { ...cand, allowArgs: true, exactArgs: undefined };
		const s2 = store.saveScript("session", wider, cand, s, "bash ./scripts/release.sh --dry");
		expect(s2.ok).toBe(false);
		expect(s2.kind).toBe("integrity");
		expect(s2.reason).toContain("S2");

		// Save in session first (S4 warns about deny rule and preserves it)
		const sess = store.saveScript("session", cand, cand, s, "bash ./scripts/release.sh --dry");
		expect(sess.ok).toBe(true);
		expect(sess.warnings.join("\n")).toContain("still takes precedence");
		expect(store.global.some((r) => r.rule.effect === "deny")).toBe(true);

		// Shadowing check before saving to project
		expect(store.shadowingScopes("project", cand)).toEqual(["session"]);
		expect(store.shadowingScopes("global", cand)).toEqual(["session"]);

		// Update file bytes, save to project -> clears session shadow
		fs.writeFileSync(f, "echo v2\n");
		const { s: s2Subj, cand: cand2 } = candidateFor("bash ./scripts/release.sh --dry");
		const proj = store.saveScript("project", cand2, cand2, s2Subj, "bash ./scripts/release.sh --dry");
		expect(proj.ok).toBe(true);
		expect(proj.clearedShadows).toEqual(["session"]);
		expect(store.sessionScripts).toHaveLength(0);
		expect(store.projectScripts).toHaveLength(1);
		expect(store.projectScripts[0].sha256).toBe(cand2.sha256);

		// Now also add a session pin again and save to global -> clears BOTH session and project shadows and persists projectFile
		expect(store.saveScript("session", cand2, cand2, s2Subj, "bash ./scripts/release.sh --dry").ok).toBe(true);
		expect(store.shadowingScopes("global", cand2)).toEqual(["session", "project"]);
		fs.writeFileSync(f, "echo v3\n");
		const { s: s3Subj, cand: cand3 } = candidateFor("bash ./scripts/release.sh --dry");
		const glob = store.saveScript("global", cand3, cand3, s3Subj, "bash ./scripts/release.sh --dry");
		expect(glob.ok).toBe(true);
		expect(glob.clearedShadows).toEqual(["session", "project"]);
		expect(store.sessionScripts).toHaveLength(0);
		expect(store.projectScripts).toHaveLength(0);
		expect(store.globalScripts).toHaveLength(1);
		expect(JSON.parse(mem.files[`${sRoot}/.pi/pi-guard.json`]).scripts).toEqual([]);
		expect(JSON.parse(mem.files["/g/rules.json"]).scripts).toHaveLength(1);

		// Replacing an existing entry in the same scope reports replaced sha256
		fs.writeFileSync(f, "echo v4\n");
		const { s: s4Subj, cand: cand4 } = candidateFor("bash ./scripts/release.sh --dry");
		const repl = store.saveScript("global", cand4, cand4, s4Subj, "bash ./scripts/release.sh --dry");
		expect(repl.ok).toBe(true);
		expect(repl.replaced).toBe(cand3.sha256);
		expect(store.globalScripts).toHaveLength(1);
		expect(store.globalScripts[0].sha256).toBe(cand4.sha256);
	});

	test("I.store: removeScript, removeScriptsByPath, recordScriptHits, and allScripts precedence", () => {
		const f1 = writeScript("scripts/one.sh", "echo 1\n");
		const f2 = writeScript("scripts/two.sh", "echo 2\n");
		const link2 = path.join(sRoot, "scripts", "two-link.sh");
		if (fs.existsSync(link2)) fs.unlinkSync(link2);
		fs.symlinkSync(f2, link2);
		const h2 = hashScript(f2);
		if (!h2.ok) throw new Error(h2.reason);

		const { store, fs: mem } = mkScriptStore({
			[`${sHome}/.pi/agent/pi-guard.json`]: JSON.stringify({
				scripts: [{ path: f2, sha256: h2.sha256, runner: "bash", runnerFlags: [], allowArgs: true }],
			}),
		});

		const { s: s1, cand: c1 } = candidateFor("bash ./scripts/one.sh");
		const { s: s2, cand: c2 } = candidateFor("bash ./scripts/two-link.sh");
		expect(store.saveScript("project", c1, c1, s1, "bash ./scripts/one.sh").ok).toBe(true);
		expect(store.saveScript("session", c2, c2, s2, "bash ./scripts/two-link.sh").ok).toBe(true);
		expect(store.saveScript("global", c1, c1, s1, "bash ./scripts/one.sh").ok).toBe(true); // clears project c1
		expect(store.saveScript("project", c1, c1, s1, "bash ./scripts/one.sh").ok).toBe(true);

		// allScripts precedence order: session > project > global > config
		const order = store.allScripts().map((e) => e.source ?? e.scope);
		expect(order).toEqual(["session", "project", "global", "config"]);

		// recordScriptHits persists project & global, increments session & config in memory without throwing
		const now = new Date("2026-12-12T10:00:00.000Z");
		store.recordScriptHits([store.projectScripts[0], store.globalScripts[0], store.configScripts[0]], now);
		expect(store.projectScripts[0].hits).toBe(1);
		expect(store.projectScripts[0].lastUsed).toBe("2026-12-12T10:00:00.000Z");
		expect(JSON.parse(mem.files[`${sRoot}/.pi/pi-guard.json`]).scripts[0].hits).toBe(1);
		expect(JSON.parse(mem.files["/g/rules.json"]).scripts[0].hits).toBe(1);
		expect(store.configScripts[0].hits).toBe(1);

		// removeScript refuses config entries
		const cfgRm = store.removeScript(store.configScripts[0]);
		expect(cfgRm.ok).toBe(false);
		expect(cfgRm.reason).toContain("config scripts");

		// removeScript removes mutable entry and persists
		const projEntry = store.projectScripts[0];
		expect(store.removeScript(projEntry).ok).toBe(true);
		expect(store.projectScripts).toHaveLength(0);
		expect(JSON.parse(mem.files[`${sRoot}/.pi/pi-guard.json`]).scripts).toHaveLength(0);

		// removeScriptsByPath matches symlink invocationPath and reports configSkipped
		const bySym = store.removeScriptsByPath("scripts/two-link.sh");
		expect(bySym).toEqual({ removed: 1, configSkipped: 1 });
		expect(store.sessionScripts).toHaveLength(0);
		expect(store.configScripts).toHaveLength(1);

		// removeScriptsByPath matches relative/canonical path across global scope
		const byRel = store.removeScriptsByPath("scripts/one.sh");
		expect(byRel).toEqual({ removed: 1, configSkipped: 0 });
		expect(store.globalScripts).toHaveLength(0);
		expect(JSON.parse(mem.files["/g/rules.json"]).scripts).toHaveLength(0);
		expect(f1).toBeTruthy();
	});

	test("B12: saveScript rolls back already-written global file when clearing project shadow fails", () => {
		writeScript("scripts/rollback.sh", "echo v1\n");
		const { s, cand } = candidateFor("bash ./scripts/rollback.sh");

		const files: Record<string, string> = {
			"/g/rules.json": JSON.stringify({ version: 1, rules: [], scripts: [] }),
		};
		let failProjectWrite = false;
		const flakeyFs: FsLike = {
			readFile: (p) => files[p],
			writeFile: (p, data) => {
				if (failProjectWrite && p === `${sRoot}/.pi/pi-guard.json`) {
					throw new Error("EACCES: project rules read-only");
				}
				files[p] = data;
			},
		};
		const store = new RuleStore({
			env: sEnv,
			globalDir: "/g",
			projectFile: `${sRoot}/.pi/pi-guard.json`,
			trusted: () => true,
			fs: flakeyFs,
		});
		store.load();

		// First save a project pin (will become a shadow when saving globally)
		expect(store.saveScript("project", cand, cand, s, "bash ./scripts/rollback.sh").ok).toBe(true);
		expect(store.projectScripts).toHaveLength(1);
		const globalBefore = files["/g/rules.json"];

		// Fail project write when saving globally -> global write must be rolled back on disk
		failProjectWrite = true;
		const res = store.saveScript("global", cand, cand, s, "bash ./scripts/rollback.sh");
		expect(res.ok).toBe(false);
		expect(res.kind).toBe("persist");
		expect(store.globalScripts).toHaveLength(0);
		expect(store.projectScripts).toHaveLength(1);
		expect(files["/g/rules.json"]).toBe(globalBefore);
	});

	test("B16: project pin inside literal ~ directory serializes unambiguously and survives reload", () => {
		const tildeScript = writeScript("~/report.sh", "#!/bin/sh\necho literal-tilde\n", 0o755);
		const { s, cand } = candidateFor("'~/report.sh'");
		expect(cand.path).toBe(tildeScript);

		const mem = memFs();
		const store = new RuleStore({
			env: sEnv,
			globalDir: "/g",
			projectFile: `${sRoot}/.pi/pi-guard.json`,
			trusted: () => true,
			fs: mem,
		});
		store.load();
		const res = store.saveScript("project", cand, cand, s, "'~/report.sh'");
		expect(res.ok).toBe(true);

		const raw = JSON.parse(mem.files[`${sRoot}/.pi/pi-guard.json`]);
		expect(raw.scripts[0].path).toBe("./~/report.sh");

		const reloaded = new RuleStore({
			env: sEnv,
			globalDir: "/g",
			projectFile: `${sRoot}/.pi/pi-guard.json`,
			trusted: () => true,
			fs: mem,
		});
		reloaded.load();
		expect(reloaded.warnings).toEqual([]);
		expect(reloaded.projectScripts).toHaveLength(1);
		expect(reloaded.projectScripts[0].path).toBe(tildeScript);
	});

	test("B19: rollback removes newly-created global file that was absent before failed save, and snapshot errors abort before writing", () => {
		writeScript("scripts/rollback-absent.sh", "echo v1\n");
		const { s, cand } = candidateFor("bash ./scripts/rollback-absent.sh");

		const files: Record<string, string> = {};
		let failProjectWrite = false;
		let failSnapshot = false;
		let writeCount = 0;
		const flakeyFs: FsLike = {
			readFile: (p) => files[p],
			readSnapshot: (p) => {
				if (failSnapshot) throw new Error("EIO: disk read failed");
				return p in files ? { exists: true, content: files[p] } : { exists: false };
			},
			writeFile: (p, data) => {
				writeCount++;
				if (failProjectWrite && p === `${sRoot}/.pi/pi-guard.json`) {
					throw new Error("EACCES: project rules read-only");
				}
				files[p] = data;
			},
			deleteFile: (p) => {
				delete files[p];
			},
		};
		const store = new RuleStore({
			env: sEnv,
			globalDir: "/g",
			projectFile: `${sRoot}/.pi/pi-guard.json`,
			trusted: () => true,
			fs: flakeyFs,
		});
		store.load();

		// Save project pin first; global file /g/rules.json is still absent
		expect(store.saveScript("project", cand, cand, s, "bash ./scripts/rollback-absent.sh").ok).toBe(true);
		expect("/g/rules.json" in files).toBe(false);

		// Fail project write during global save -> newly-created /g/rules.json must be deleted on rollback
		failProjectWrite = true;
		const res = store.saveScript("global", cand, cand, s, "bash ./scripts/rollback-absent.sh");
		expect(res.ok).toBe(false);
		expect(res.kind).toBe("persist");
		expect("/g/rules.json" in files).toBe(false);
		expect(store.globalScripts).toHaveLength(0);
		expect(store.projectScripts).toHaveLength(1);

		// Snapshot read failure aborts before calling writeFile at all
		const writesBefore = writeCount;
		failSnapshot = true;
		const snapRes = store.saveScript("global", cand, cand, s, "bash ./scripts/rollback-absent.sh");
		expect(snapRes.ok).toBe(false);
		expect(snapRes.kind).toBe("persist");
		expect(writeCount).toBe(writesBefore);
	});
});

describe("I.admit: the admit key of ~/.pi/agent/pi-guard.json (SPEC-decidable V31, T23 P2.5)", () => {
	const cfg = "/home/dev/.pi/agent/pi-guard.json";
	const load = (o: unknown) => {
		const store = new RuleStore({ env, globalDir: "/g", projectFile: `${ROOT}/.pi/pi-guard.json`, trusted: () => true, fs: memFs({ [cfg]: JSON.stringify(o) }), configFile: cfg });
		store.load();
		return store;
	};
	const entry = { tool: "ask_user", source: "npm:pi-ask-user", scope: "user", origin: "package", path: "npm/node_modules/pi-ask-user/index.ts", role: "plain" };
	test("is a known key, parsed into entries, with no warning", () => {
		const store = load({ sandbox: "on", admit: [entry] });
		expect(store.warnings).toEqual([]);
		expect(store.settings.admit?.map((e) => [e.tool, e.role, e.path])).toEqual([["ask_user", "plain", "npm/node_modules/pi-ask-user/index.ts"]]);
		expect(store.settings.admit?.[0].source.test("npm:pi-ask-user")).toBe(true);
	});
	test("a malformed entry is skipped with a warning naming the file; the others load", () => {
		const store = load({ admit: [{ ...entry, role: "root" }, { ...entry, tool: "ask_other" }] });
		expect(store.settings.admit?.map((e) => e.tool)).toEqual(["ask_other"]);
		expect(store.warnings).toEqual([expect.stringMatching(/^\/home\/dev\/\.pi\/agent\/pi-guard\.json: admit entry 1: /)]);
	});
	test("an admit key that is not a list is ignored with a warning", () => {
		const store = load({ admit: { ask_user: entry } });
		expect(store.settings.admit).toBeUndefined();
		expect(store.warnings).toEqual([`${cfg}: admit should be a list of entries; ignored`]);
	});
	test("no admit key: no entries", () => {
		expect(load({ sandbox: "on" }).settings.admit).toBeUndefined();
	});
});
