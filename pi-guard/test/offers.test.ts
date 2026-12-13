import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { checkS3 } from "../src/harddeny.ts";
import { analyse } from "../src/decide.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { askSample, env as uiEnv } from "../bench/ui-samples.ts";
import { coversText, defaultWhat, examples, planOffers, scriptExamples } from "../src/offers.ts";
import { parseCommand } from "../src/parse.ts";
import { describe as describeRule, describeHuman, matches, parseRule, type Rule, ruleLabel, type Subject } from "../src/rules.ts";
import { hashScript, type PendingMutation, type ScriptEntry, type ScriptMatch } from "../src/scripts.ts";
import { type FsLike, RuleStore } from "../src/store.ts";

const env = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
const ROOT = env.root;

function plan(cmd: string, rules: Rule[] = [], trusted = true, cwd = ROOT) {
	const parsed = parseCommand(cmd, cwd, env);
	const subjects: Subject[] = parsed.commands.map((c) => ({ tool: "bash", cmd: c }));
	return { p: planOffers(subjects, parsed, rules, env, trusted), subjects };
}

describe("offers never include a rule that misses the approved call", () => {
	test("every offered rule covers its subject, for many calls", () => {
		for (const cmd of ["pnpm test", "pnpm test --filter web", "git push origin feat", "git push --force origin feat", "npm run build -- --prod", "cd ~/proj && pnpm test", "chmod -R u+w build", "find . -name x -delete"]) {
			const { p } = plan(cmd);
			for (const o of p.options) {
				const covers = p.uncovered.every((s) => o.rules.some((r) => matches(r, s, env)));
				const noStray = o.rules.every((r) => p.uncovered.some((s) => matches(r, s, env)));
				expect([cmd, o.where, o.what, covers, noStray]).toEqual([cmd, o.where, o.what, true, true]);
			}
		}
	});
	test("rm -rf dist offers only Allow once, with a reason", () => {
		const { p } = plan("rm -rf dist");
		expect(p.options).toEqual([]);
		expect(p.reason).toContain("delete");
	});
	test("each git push needs its own diff review", () => {
		const { p } = plan("git push --force origin feat");
		expect(p.options).toEqual([]);
		expect(p.reason).toContain("diff");
	});
	test("project scope hidden when untrusted", () => {
		const { p } = plan("pnpm test", [], false);
		expect(p.options.some((o) => o.where === "project")).toBe(false);
		expect(p.options.some((o) => o.where === "session")).toBe(true);
	});
	test("dynamic commands cannot be remembered", () => {
		const { p } = plan("cat $F > out.txt");
		expect(p.options).toEqual([]);
		expect(p.reason).toBeDefined();
	});
	test("default WHAT: exact for a bare call, any args otherwise", () => {
		expect(defaultWhat(plan("pnpm test").p, "project")).toBe("exact");
		expect(defaultWhat(plan("pnpm test --filter web").p, "project")).toBe("args");
	});
});

describe("cd never gets a rule", () => {
	test("cd outside the project is not an uncovered subject", () => {
		const { p } = plan("cd /tmp/x && pnpm test");
		expect(p.uncovered.map((s) => (s as { cmd: { program: string } }).cmd.program)).toEqual(["pnpm"]);
	});
	test("analyse: cd + covered command is allowed by the rule alone", () => {
		const rule = parseRule("pnpm test", env, { pathGlob: `${ROOT}/**` }).rule as Rule;
		const a = analyse({ tool: "bash", input: { command: "cd /home/dev/proj/web && pnpm test" } }, { env, cwd: ROOT, rules: [rule], monitor: new TraceMonitor(env) });
		expect(a.final?.decision).toBe("allow");
		expect(a.final?.matched).toEqual([rule]);
	});
	test("analyse: cd outside the project still asks for the moved command", () => {
		const rule = parseRule("pnpm test", env, { pathGlob: `${ROOT}/**` }).rule as Rule;
		const a = analyse({ tool: "bash", input: { command: "cd /tmp && pnpm test" } }, { env, cwd: ROOT, rules: [rule], monitor: new TraceMonitor(env) });
		expect(a.pending?.decision).toBe("ask");
	});
});

describe("human labels", () => {
	test("project glob as ./**, home as ~, force deny-list summarised", () => {
		const push = checkS3(parseRule("git push *", env, { pathGlob: `${ROOT}/**` }).rule as Rule, env).rule as Rule;
		expect(describeHuman(push, env)).toBe("git push … (no force) +network in ./**");
		expect(describeHuman({ effect: "allow", tool: "bash", program: "ls", argv: [], extraArgs: true, pathGlob: "/home/dev/other/**" }, env)).toBe("ls … in ~/other/**");
		expect(describeHuman({ effect: "deny", tool: "bash", program: "rm", argv: [], extraArgs: true }, env)).toBe("deny rm … anywhere");
		// A bash deny rule applies in every directory, whatever pathGlob it carries.
		const scopedDeny: Rule = { effect: "deny", tool: "bash", program: "rm", argv: [], extraArgs: true, pathGlob: `${env.root}/**` };
		expect(describeHuman(scopedDeny, env)).toBe("deny rm … anywhere");
		expect(describeRule(scopedDeny)).toBe("deny rm [any args] anywhere");
		expect(describeRule({ effect: "deny", tool: "edit", pathGlob: `${env.root}/**` })).toBe(`deny edit ${env.root}/**`);
		expect(ruleLabel({ effect: "allow", tool: "edit", pathGlob: `${ROOT}/src/**` }, env)).toBe("edit ./src/**");
		expect(ruleLabel({ effect: "allow", tool: "bash", program: "pnpm", argv: ["test"], extraArgs: false }, env)).toBe("pnpm test");
		const label = describeHuman(push, env);
		expect(label).not.toContain("not{");
		expect(label).not.toContain(ROOT);
	});
});

describe("remember examples", () => {
	test("exact rule covers the call and its cd form, still asks for added flags and chains", () => {
		const r = plan("pnpm test").p.options.find((o) => o.where === "project" && o.what === "exact")?.rules as Rule[];
		const ex = examples("pnpm test", r, ROOT, env);
		expect(ex.covers).toEqual(["pnpm test", "cd ~/proj && pnpm test"]);
		expect(ex.asks).toEqual(["pnpm test --update", "pnpm test; rm -rf src"]);
	});
	test("any-args rule moves the added-flag variant to covers", () => {
		const r = plan("pnpm test").p.options.find((o) => o.where === "project" && o.what === "args")?.rules as Rule[];
		expect(examples("pnpm test", r, ROOT, env).covers).toContain("pnpm test --update");
	});
});

describe("store: hits, edit, move, delete, config file", () => {
	function memFs(init: Record<string, string> = {}): FsLike & { files: Record<string, string> } {
		const files = { ...init };
		return { files, readFile: (p) => files[p], writeFile: (p, d) => void (files[p] = d) };
	}
	const mk = (files: Record<string, string> = {}) => {
		const fs = memFs(files);
		const store = new RuleStore({ env, globalDir: "/g", projectFile: `${ROOT}/.pi/pi-guard.json`, trusted: () => true, fs, configFile: "/home/dev/.pi/agent/pi-guard.json" });
		store.load();
		return { store, fs };
	};
	test("hits and lastUsed persist", () => {
		const { store, fs } = mk({ "/g/rules.json": JSON.stringify({ rules: ["pnpm test"] }) });
		store.recordHits([store.global[0].rule], new Date("2026-11-18T00:00:00Z"));
		expect(JSON.parse(fs.files["/g/rules.json"]).rules[0]).toMatchObject({ hits: 1, lastUsed: "2026-11-18T00:00:00.000Z" });
		const { store: again } = mk(fs.files);
		expect(again.global[0].hits).toBe(1);
	});
	test("move to project confines the path; delete removes", () => {
		const { store } = mk({ "/g/rules.json": JSON.stringify({ rules: ["pnpm lint *"] }) });
		expect(store.replace(store.global[0], store.global[0].rule, "project").ok).toBe(true);
		expect(store.project[0].rule.pathGlob).toBe(`${ROOT}/**`);
		expect(store.remove(store.project[0]).ok).toBe(true);
		expect(store.all().length).toBe(0);
	});
	test("config file is lenient and read-only from the manager", () => {
		const { store } = mk({ "/home/dev/.pi/agent/pi-guard.json": JSON.stringify({ rules: ["npm run *", "dd *"], colour: "x", thresholds: { allowMin: 2 } }) });
		expect(store.config.map((r) => r.rule.program)).toEqual(["npm"]);
		const w = store.warnings.join("\n");
		expect(w).toContain('unknown key "colour"');
		expect(w).toContain("rejected");
		expect(w).toContain("thresholds.allowMin");
		expect(store.remove(store.config[0]).ok).toBe(false);
	});
	test("broken config gives a warning, not a crash", () => {
		const { store } = mk({ "/home/dev/.pi/agent/pi-guard.json": "{ nope" });
		expect(store.warnings[0]).toContain("not valid JSON");
	});
});
describe("a command that may run in two dirs", () => {
	test("offers each rule once, and the rule covers the call", () => {
		const s = askSample("cd /tmp/x; rm y");
		for (const o of s.plan.options) expect(new Set(o.rules.map((r) => JSON.stringify(r))).size).toBe(o.rules.length);
		const args = s.plan.options.find((o) => o.what === "args");
		expect(args && coversText("cd /tmp/x; rm y", args.rules, uiEnv.root, uiEnv)).toBe(true);
	});
});

describe("checksum-pinned script offers (V1, V3, V15)", () => {
	function withTempProj(
		fn: (ctx: { root: string; home: string; scratchDir: string; env: { root: string; home: string; cdpath: false; scratch: string[] } }) => void,
	) {
		const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-offers-")));
		const home = path.join(base, "home");
		const root = path.join(home, "proj");
		const scratchDir = path.join(base, "scratch");
		fs.mkdirSync(path.join(root, "scripts"), { recursive: true });
		fs.mkdirSync(scratchDir, { recursive: true });
		try {
			fn({ root, home, scratchDir, env: { root, home, cdpath: false, scratch: [scratchDir] } });
		} finally {
			fs.rmSync(base, { recursive: true, force: true });
		}
	}

	test("V15/V3: eligible script emits checksum-pinned scriptOptions, never unpinned Rule offers, and defaults to script-exact", () => {
		withTempProj(({ root, env: e }) => {
			const scriptPath = path.join(root, "scripts", "build.sh");
			fs.writeFileSync(scriptPath, "#!/usr/bin/env bash\necho build\n");
			const hashed = hashScript(scriptPath);
			expect(hashed.ok).toBe(true);
			if (!hashed.ok) return;

			const cmd = "bash -e ./scripts/build.sh --prod";
			const parsed = parseCommand(cmd, root, e);
			const subjects: Subject[] = parsed.commands.map((c) => ({ tool: "bash", cmd: c }));
			const p = planOffers(subjects, parsed, [], e, true);

			expect(p.options).toEqual([]);
			expect(p.scriptTarget).toEqual({ path: scriptPath, runner: "bash", sha256: hashed.sha256 });
			expect(p.scriptOptions?.length).toBe(6); // 3 scopes x 2 whats
			for (const where of ["project", "global", "session"] as const) {
				// Even with extra script args (--prod), defaultWhat MUST pick script-exact (V15)
				expect(defaultWhat(p, where)).toBe("script-exact");
				const exact = p.scriptOptions?.find((o) => o.where === where && o.what === "script-exact");
				const anyArgs = p.scriptOptions?.find((o) => o.where === where && o.what === "script-args");
				expect(exact?.entries[0]).toMatchObject({
					path: scriptPath,
					runner: "bash",
					runnerFlags: ["-e"],
					sha256: hashed.sha256,
					allowArgs: false,
					exactArgs: ["--prod"],
				});
				expect(anyArgs?.entries[0]).toMatchObject({
					path: scriptPath,
					runner: "bash",
					runnerFlags: ["-e"],
					sha256: hashed.sha256,
					allowArgs: true,
				});
			}

			// Untrusted project hides project scope
			const untrusted = planOffers(subjects, parsed, [], e, false);
			expect(untrusted.scriptOptions?.some((o) => o.where === "project")).toBe(false);
			expect(untrusted.scriptOptions?.some((o) => o.where === "session")).toBe(true);

			// scriptExamples distinguishes exact vs args and always includes "if <path> changes"
			const exactOpt = p.scriptOptions!.find((o) => o.where === "project" && o.what === "script-exact")!;
			const argsOpt = p.scriptOptions!.find((o) => o.where === "project" && o.what === "script-args")!;
			const exExact = scriptExamples(exactOpt.targets[0], exactOpt.entries[0], e);
			expect(exExact.covers).toEqual(["bash -e ./scripts/build.sh --prod"]);
			expect(exExact.asks).toContain("if ./scripts/build.sh changes");
			expect(exExact.asks.some((a) => a.includes("--other"))).toBe(true);

			const exArgs = scriptExamples(argsOpt.targets[0], argsOpt.entries[0], e);
			expect(exArgs.covers).toContain("bash -e ./scripts/build.sh --prod");
			expect(exArgs.covers.some((c) => c.includes("--other"))).toBe(true);
			expect(exArgs.asks).toContain("if ./scripts/build.sh changes");
		});
	});

	test("V15: missing or ineligible script never falls back to unpinned interpreter Rule offers", () => {
		withTempProj(({ root, scratchDir, env: e }) => {
			// Missing file
			const missingParsed = parseCommand("python3 ./scripts/missing.py", root, e);
			const missingPlan = planOffers(
				missingParsed.commands.map((c) => ({ tool: "bash" as const, cmd: c })),
				missingParsed,
				[],
				e,
				true,
			);
			expect(missingPlan.options).toEqual([]);
			expect(missingPlan.scriptOptions).toEqual([]);
			expect(missingPlan.reason).toBeDefined();

			// Scratch file outside project
			const scratch = path.join(scratchDir, "temp.py");
			fs.writeFileSync(scratch, "print(1)\n");
			const scratchParsed = parseCommand(`python3 ${scratch}`, root, e);
			const scratchPlan = planOffers(
				scratchParsed.commands.map((c) => ({ tool: "bash" as const, cmd: c })),
				scratchParsed,
				[],
				e,
				true,
			);
			expect(scratchPlan.options).toEqual([]);
			expect(scratchPlan.scriptOptions).toEqual([]);
			expect(scratchPlan.reason).toContain("scratch");
		});
	});

	test("V1: changed script stays in uncovered even when a broad Rule matches, offering updated checksum pin", () => {
		withTempProj(({ root, env: e }) => {
			const scriptPath = path.join(root, "scripts", "deploy.sh");
			fs.writeFileSync(scriptPath, "#!/usr/bin/env bash\necho v1\n");
			const v1 = hashScript(scriptPath);
			expect(v1.ok).toBe(true);
			if (!v1.ok) return;

			const pinned: ScriptEntry = {
				path: scriptPath,
				sha256: v1.sha256,
				runner: "bash",
				runnerFlags: [],
				allowArgs: false,
				exactArgs: [],
				pathGlob: `${root}/**`,
				scope: "project",
			};

			// Modify script on disk
			fs.writeFileSync(scriptPath, "#!/usr/bin/env bash\necho v2\n");
			const v2 = hashScript(scriptPath);
			expect(v2.ok).toBe(true);
			if (!v2.ok) return;

			const broadRule: Rule = { effect: "allow", tool: "bash", program: "bash", argv: [], extraArgs: true };
			const cmd = "bash ./scripts/deploy.sh";
			const parsed = parseCommand(cmd, root, e);
			const subjects: Subject[] = parsed.commands.map((c) => ({ tool: "bash", cmd: c }));
			const p = planOffers(subjects, parsed, [broadRule], e, true, { scripts: [pinned] });

			expect(p.uncovered).toHaveLength(1);
			expect(p.options).toEqual([]);
			expect(p.scriptTarget?.sha256).toBe(v2.sha256);
			expect(p.scriptOptions?.some((o) => o.where === "project" && o.what === "script-exact" && o.entries[0].sha256 === v2.sha256)).toBe(true);
		});
	});

	test("V1/V15: unverifiable script match or concurrent pending mutation offers Allow once only", () => {
		withTempProj(({ root, env: e }) => {
			const scriptPath = path.join(root, "scripts", "run.sh");
			fs.writeFileSync(scriptPath, "#!/usr/bin/env bash\necho ok\n");
			const cmd = "bash ./scripts/run.sh";
			const parsed = parseCommand(cmd, root, e);
			const subjects: Subject[] = parsed.commands.map((c) => ({ tool: "bash", cmd: c }));

			const unvMatches: ScriptMatch[] = [{ status: "unverifiable", reason: "symlink retargeted" }];
			const pUnv = planOffers(subjects, parsed, [], e, true, { scriptMatches: unvMatches });
			expect(pUnv.options).toEqual([]);
			expect(pUnv.scriptOptions).toEqual([]);
			expect(pUnv.reason).toBe("symlink retargeted");

			const pending = new Map<string, PendingMutation>([["call-1", { kind: "file", path: scriptPath }]]);
			const pPending = planOffers(subjects, parsed, [], e, true, { pendingMutations: pending });
			expect(pPending.options).toEqual([]);
			expect(pPending.scriptOptions).toEqual([]);
			expect(pPending.reason).toContain("concurrent file mutation");
		});
	});

	test("V15: mixed script + non-script command returns Allow once with clear reason", () => {
		withTempProj(({ root, env: e }) => {
			const scriptPath = path.join(root, "scripts", "gen.sh");
			fs.writeFileSync(scriptPath, "#!/usr/bin/env bash\necho gen\n");
			const cmd = "bash ./scripts/gen.sh && pnpm test";
			const parsed = parseCommand(cmd, root, e);
			const subjects: Subject[] = parsed.commands.map((c) => ({ tool: "bash", cmd: c }));
			const p = planOffers(subjects, parsed, [], e, true);

			expect(p.options).toEqual([]);
			expect(p.scriptOptions).toEqual([]);
			expect(p.reason).toBe("includes a script and another command; approve once or run separately to allowlist the script");
		});
	});

	test("B3/I.offers: project script with out-of-project input redirect (< /dev/null) still offers session and global scriptOptions", () => {
		withTempProj(({ root, env: e }) => {
			const scriptPath = path.join(root, "scripts", "stdin.sh");
			fs.writeFileSync(scriptPath, "#!/usr/bin/env bash\necho ok\n");
			const cmd = "bash ./scripts/stdin.sh < /dev/null";
			const parsed = parseCommand(cmd, root, e);
			const subjects: Subject[] = parsed.commands.map((c) => ({ tool: "bash", cmd: c }));
			const p = planOffers(subjects, parsed, [], e, true);

			expect(p.options).toEqual([]);
			expect(p.scriptOptions?.some((o) => o.where === "session" && o.what === "script-exact")).toBe(true);
			expect(p.scriptOptions?.some((o) => o.where === "session" && o.what === "script-args")).toBe(true);
			expect(p.scriptOptions?.some((o) => o.where === "global" && o.what === "script-exact")).toBe(true);
			expect(p.scriptOptions?.some((o) => o.where === "project")).toBe(false);
		});
	});

	test("B2/V4: compound left-hand pipeline with concurrent writer offers Allow once only", () => {
		withTempProj(({ root, env: e }) => {
			const scriptPath = path.join(root, "scripts", "pipe.sh");
			fs.writeFileSync(scriptPath, "#!/usr/bin/env bash\necho ok\n");
			const teeAllow: Rule = { effect: "allow", tool: "bash", program: "tee", argv: [], extraArgs: true };
			const cmd = "{ bash ./scripts/pipe.sh; ls; } | tee ./scripts/pipe.sh";
			const parsed = parseCommand(cmd, root, e);
			const subjects: Subject[] = parsed.commands.map((c) => ({ tool: "bash", cmd: c }));
			const p = planOffers(subjects, parsed, [teeAllow], e, true);

			expect(p.options).toEqual([]);
			expect(p.scriptOptions).toEqual([]);
			expect(p.reason).toContain("same pipeline");
		});
	});

	test("B15/I.offers: outer block redirect opened in caller cwd still produces project scriptOptions after inner cd", () => {
		withTempProj(({ root, env: e }) => {
			const subDir = path.join(root, "sub");
			const logsDir = path.join(root, "logs");
			fs.mkdirSync(subDir, { recursive: true });
			fs.mkdirSync(logsDir, { recursive: true });
			fs.symlinkSync(logsDir, path.join(root, "loglink"));
			fs.writeFileSync(path.join(subDir, "inner.sh"), "#!/usr/bin/env bash\necho ok\n");

			const cmd = "{ cd sub && bash ./inner.sh; } > loglink/../out.log";
			const parsed = parseCommand(cmd, root, e);
			const subjects: Subject[] = parsed.commands.map((c) => ({ tool: "bash", cmd: c }));
			const cdAllow: Rule = { effect: "allow", tool: "bash", program: "cd", argv: [], extraArgs: true };
			const p = planOffers(subjects, parsed, [cdAllow], e, true);

			expect(p.options).toEqual([]);
			expect(p.scriptOptions?.some((o) => o.where === "project" && o.what === "script-exact")).toBe(true);
		});
	});
});
