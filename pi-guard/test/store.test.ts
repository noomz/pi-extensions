import { describe, expect, test } from "bun:test";
import { analyse } from "../src/decide.ts";
import { checkS3 } from "../src/harddeny.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { parseCommand } from "../src/parse.ts";
import { contains, matches, parseRule, type Rule, type Subject } from "../src/rules.ts";
import { type FsLike, generalise, RuleStore } from "../src/store.ts";

const env = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
const ROOT = env.root;

function memFs(init: Record<string, string> = {}): FsLike & { files: Record<string, string> } {
	const files = { ...init };
	return { files, readFile: (p) => files[p], writeFile: (p, d) => void (files[p] = d) };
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
