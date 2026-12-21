/**
 * Differential test: the TS decision procedures against the Dafny model of
 * proofs/{Glob,Rules,Decide}.dfy, compiled to JS by test/dafny/build.ts (built
 * in beforeAll when missing or stale; no dafny binary fails the test). The
 * proofs hold for the model; this test checks that the TS decides like it.
 * PROPS_RUNS sets the run count (default 2000; `bun run test:dafny` uses 10000).
 *
 * The one expected mismatch class, tallied as "glob ..": Glob.Contains omits
 * globContains()'s ".." check, which only rejects more, so TS may say false
 * where the model says true, only that direction, only when b's literal prefix
 * holds "..". Any other mismatch fails.
 *
 * Comparison rules: CheckS3 and PrepareSave deny lists compare as sets (TS
 * filters through a Set). confined is computed here, as checkS3() computes it
 * (pathGlob set, not "/**", home not inside its directory); on a CheckS3
 * mismatch, check that first.
 *
 * The decision unit computes the facts Decide.Req takes (hard-deny, monitor,
 * provenance, builtin, onlySetsDir) with the same exported functions analyse()
 * calls, so it checks how analyse() combines them with the rules (precedence
 * and coverage), not the facts themselves. It compares the deterministic
 * verdict only: a call left to Jev or an ask card counts as Asked.
 */
import { afterAll, beforeAll, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import fc from "fast-check";
import { jobFormWhy, lifetimeWhy, remoteLifetimeWhy } from "../src/admit.ts";
import { analyse, type Call, type Decision, owedOf, prepare } from "../src/decide.ts";
import { legacyUnseen } from "../src/grants.ts";
import { buildRequest } from "../src/request.ts";
import { type Env, flagHits, freshWorktree, inProject, onceOnly, onlySetsDir, positional, readableInputs, scratchFile, tagsOf, within, worktreesOf } from "../src/effects.ts";
import { codeBearingWrite } from "../src/code-bearing.ts";
import { forgeRead } from "../src/forge.ts";
import { checkS3, dangerFlags, hardDenyBash, hardDenyFile } from "../src/harddeny.ts";
import { callEnv } from "../src/gate.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { DYN, parseCommand, SHELLS } from "../src/parse.ts";
import { traceableArgs } from "../src/provenance.ts";
import { bashSubjects, REMOTE_ENV, remoteSetsDir } from "../src/remote.ts";
import { contains, globMatch, matches, parseRule, type Rule, type Subject } from "../src/rules.ts";
import { bashRoute, type RouteInput } from "../src/route.ts";
import { askFromFacts, type WallFacts } from "../src/box/walls.ts";
import { prepareSave, type Scope } from "../src/store.ts";
import { projectFileReview } from "../src/trusted-dirs.ts";
import { candidate } from "../src/offers.ts";
import { command, env, pair, ROOT_GLOBS, rooted, rootedSubjects, rule as ruleArb, rulesFor, runs, simple, subjects, trust, WHATS } from "./gen.ts";
import { type Canon, loadModel, type Model, type ModelReq, type Verdict } from "./dafny/model.ts";
import { type Features, features } from "./z3/encode.ts";

const TIMEOUT = 600_000;
let M: Model;
beforeAll(() => {
	M = loadModel();
}, 120_000);

/** Branch x result counts, printed after the run: a branch with no hits is a generator gap. */
const tallies = new Map<string, Map<string, { true: number; false: number }>>();
function tally(table: string, branch: string, result: boolean) {
	const t = tallies.get(table) ?? new Map();
	tallies.set(table, t);
	const row = t.get(branch) ?? { true: 0, false: 0 };
	t.set(branch, row);
	row[result ? "true" : "false"]++;
}
afterAll(() => {
	for (const [name, t] of tallies) {
		const rows = [...t].map(([b, r]) => "  " + b.padEnd(24) + String(r.true).padStart(7) + String(r.false).padStart(7));
		console.log(name + " (runs " + runs + ")\n  " + "branch".padEnd(24) + "   true  false\n" + rows.join("\n"));
	}
});

const bash = (cmd: string): Subject => bashSubjects(parseCommand(cmd, env.root, env)).subjects.at(-1) as Subject;
const rule = (text: string) => parseRule(text, env).rule as Rule;

test("the compiled model loads: Glob.Match on known cases", () => {
	expect(M.globMatch("/p/src/**", "/p/src/a/b.ts")).toBe(true);
	expect(M.globMatch("/p/src/*", "/p/src/a/b.ts")).toBe(false);
});

test("hand cases: matches() and Rules.Matches agree", () => {
	const push = rule("git push *");
	for (const [cmd, want] of [
		["git push origin +main", false],
		["git push origin main", false],
	] as const) {
		const s = bash(cmd);
		expect([cmd, matches(push, s, env), M.matches(push, features(s, env))]).toEqual([cmd, want, want]);
	}
});

test("a glob ? matches one character, as the model reads a string: one code point", () => {
	for (const [g, p] of [
		["/x/?", "/x/" + String.fromCodePoint(0x1f600)],
		["/x/?.ts", "/x/" + String.fromCodePoint(0xe9) + ".ts"],
	]) expect([g, p, globMatch(g, p)]).toEqual([g, p, M.globMatch(g, p)]);
});

// ---------------------------------------------------------------------------
// Generators beyond test/gen.ts: the calls and rules that reach every branch
// ---------------------------------------------------------------------------

/** Calls the shared generators rarely or never produce: once-only, privileged, dynamic, ambiguous, refspec, protected writes. */
const EDGE = [
	"ssh build-mac ls", "scp a build-mac:b", "rsync -a src build-mac:x", "sudo ls", "git push origin +main", "git push origin :old", "git push origin main",
	"git --git-dir x push origin main", "git -C x status", "rm -rf $X", "ls $HOME", "cd src", "cd /tmp && ls", "echo hi > ~/.ssh/x",
	"curl https://x.example", "git status", "ls -la src", "rm -r src/a", "chmod -R 755 src", "find . -delete", "cat ~/.ssh/id_ed25519",
	"git --foo x push origin main", "npm --prefix x run test", "docker -H h run img", "git push origin $BRANCH", "rm -rf \"$X\"/a", "cat $(echo x)",
];
const edge = fc.oneof(fc.constantFrom(...EDGE), fc.constantFrom(...EDGE).map((c) => "ssh build-mac '" + c.replace(/'/g, "") + "'"));
/** Paths outside the BMP: "?" reads one code point (the regression in test/rules.test.ts). */
const WIDE = env.root + "/src/" + String.fromCodePoint(0x1f600) + ".ts";
const files = fc.tuple(fc.constantFrom("edit", "write"), fc.constantFrom(WIDE, env.root + "/src/ab.ts")).map(([tool, path]) => [{ tool, path } as Subject]);
const allSubjects = fc.oneof({ arbitrary: subjects, weight: 6 }, { arbitrary: edge.map((c) => bashSubjects(parseCommand(c, env.root, env)).subjects), weight: 2 }, { arbitrary: files, weight: 1 });

/** Rules the parser and the offers produce for a call, on its host or locally. */
const offeredFor = (cmd: fc.Arbitrary<string>) =>
	fc.tuple(cmd, fc.constantFrom(...WHATS), fc.constantFrom(undefined, "build-mac")).chain(([c, w, h]) => {
		const rs = [...rulesFor(c, w, h), ...rulesFor(c, w)];
		return rs.length ? fc.constantFrom(...rs) : ruleArb;
	});
const flipEffect = (r: fc.Arbitrary<Rule>) => fc.tuple(r, fc.constantFrom("allow", "deny", "ask")).map(([x, e]) => ({ ...x, effect: e }) as Rule);
const matchRules = fc.oneof(ruleArb, offeredFor(command), flipEffect(offeredFor(edge)), fc.constant(trust), fc.constant({ ...trust, effect: "deny" } as Rule));

/** Rules aimed at one subject, so the deep guards (flags, path, net, refspec) are reached: its offers and loose rules on its program. */
function near(s: Subject, e: Env = env): fc.Arbitrary<Rule> {
	const offers = (["exact", "args", "wider", "trust"] as const).map((w) => candidate(s, w, e)).filter((r): r is Rule => r !== undefined);
	const pos = s.tool === "bash" ? positional(s.cmd) : [];
	const loose = fc
		.record({
			effect: fc.constantFrom("allow", "allow", "deny", "ask"),
			argv: fc.nat(2),
			extraArgs: fc.boolean(),
			net: fc.boolean(),
			glob: fc.constantFrom(undefined, e.root + "/**", e.root + "/src/**", e.root + "/src/?.ts", "/tmp/**", REMOTE_ENV.root + "/**", ...(e.roots ?? []).map((r) => r + "/**")),
			deny: fc.option(fc.subarray(["-r", "-f", "--force", "-l", "-a", "-la"]), { nil: undefined }),
		})
		.map((o): Rule => {
			const base: Rule = s.tool === "bash" ? { effect: o.effect, tool: "bash", program: s.cmd.program, argv: pos.slice(0, o.argv), extraArgs: o.extraArgs, host: s.host } : { effect: o.effect, tool: s.tool };
			if (o.net) base.net = true;
			if (o.glob) base.pathGlob = o.glob;
			if (o.deny) base.flags = { deny: o.deny };
			if (base.host === undefined) delete base.host;
			return base;
		});
	const variants = offers.flatMap((r) => [r, { ...r, pathGlob: e.root + "/**" }, { ...r, net: !r.net }, { ...r, effect: "deny" } as Rule]);
	return variants.length ? fc.oneof(fc.constantFrom(...variants), loose) : loose;
}
const withRules = (ss: Subject[], e: Env, also: fc.Arbitrary<Rule> = matchRules) => fc.tuple(fc.constant(ss), ss.length ? fc.oneof(also, fc.nat(ss.length - 1).chain((i) => near(ss[i], e))) : also);
const subjectAndRule = allSubjects.chain((ss) => withRules(ss, env));
const rootGlobRule = fc.tuple(ruleArb, fc.constantFrom(...ROOT_GLOBS)).map(([r, g]) => ({ ...r, pathGlob: g }) as Rule);
const rootedSubjectAndRule = rootedSubjects.chain((ss) => withRules(ss, rooted, fc.oneof(matchRules, rootGlobRule)));

const S3_PROGRAMS = ["rm", "chmod", "chown", "chgrp", "git", "find", "mkfs", "mkfs.ext4", "wipefs", "shutdown", "dd", "init", "sh", "bash", "eval", "source", ".", "sudo", "doas", "xargs", "env", "ls", "ssh", "scp", "docker", ""];
const S3_FLAGS = ["-r", "-R", "--recursive", "--recur", "--rec", "-rf", "-fr", "-f", "--force", "--force-w", "--force-with-lease", "-D", "--hard", "-delete", "-exec", "-c", "-n"];
const S3_GLOBS = ["/**", env.root + "/**", env.root, env.home + "/**", env.home, env.home + "/x/**", "/tmp/**", "/home/**"];
const s3Rule: fc.Arbitrary<Rule> = fc.oneof(
	{
		weight: 6,
		arbitrary: fc.record(
			{
				effect: fc.constantFrom("allow", "allow", "allow", "deny", "ask"),
				tool: fc.constantFrom("bash", "bash", "bash", "edit", "write", "*"),
				program: fc.constantFrom(...S3_PROGRAMS),
				argv: fc.array(fc.constantFrom("push", "status", "origin"), { maxLength: 2 }),
				extraArgs: fc.boolean(),
				flags: fc.record({ allow: fc.array(fc.constantFrom(...S3_FLAGS), { maxLength: 3 }), deny: fc.array(fc.constantFrom(...S3_FLAGS), { maxLength: 3 }) }, { requiredKeys: [] }),
				pathGlob: fc.constantFrom(...S3_GLOBS),
				net: fc.boolean(),
				host: fc.constant("build-mac"),
			},
			{ requiredKeys: ["effect", "tool", "program"] },
		) as fc.Arbitrary<Rule>,
	},
	{
		weight: 1,
		arbitrary: fc.record(
			{ effect: fc.constantFrom("allow", "deny"), tool: fc.constantFrom("bash", "*", "edit"), host: fc.constantFrom("build-mac", ""), readonly: fc.constant(true), program: fc.constantFrom("", "ls"), argv: fc.constantFrom([], ["x"]) },
			{ requiredKeys: ["effect", "tool", "readonly"] },
		) as fc.Arbitrary<Rule>,
	},
);

// ---------------------------------------------------------------------------
// matches() vs Rules.Matches
// ---------------------------------------------------------------------------

/** The guard of Rules.Matches that decides, in the model's order, and the result it implies. */
function matchBranch(r: Rule, f: Features): [string, boolean] {
	if (!(r.tool === "*" || r.tool === f.tool)) return ["tool", false];
	if (f.tool !== "bash") return ["file", !r.readonly && !r.program && r.argv === undefined && !(r.effect === "allow" && f.pathProt) && (r.pathGlob === undefined || globMatch(r.pathGlob, f.path))];
	const strict = r.effect === "allow";
	const argv = r.argv ?? [];
	if (r.host !== f.host && (strict || r.host !== undefined)) return ["host", false];
	if (r.readonly) return ["readonly", strict && f.host !== undefined && f.remoteRO];
	if (strict && f.dynamic) return ["dynamic", false];
	if (strict && f.onceOnly) return ["onceOnly", false];
	if (r.program !== undefined && r.program !== f.program) return ["program", false];
	if (!strict && f.ambiguous) return ["ambiguous", argv.length === 0 || f.pos.includes(argv[0]) || f.pos.includes(DYN)];
	if (strict && f.ambiguous && argv.length > 0) return ["ambiguous", false];
	if (argv.length > f.pos.length || argv.some((a, i) => f.pos[i] !== a && !(f.pos[i] === DYN && !strict))) return ["argv", false];
	if (!strict) return ["deny/ask", true];
	const allowed = (x: string) => (r.extraArgs ? r.flags?.allow === undefined || r.flags.allow.includes(x) : (r.flags?.allow ?? []).includes(x));
	const denied = (x: string) => r.extraArgs && (r.flags?.deny ?? []).some((d) => flagHits(x, d));
	if ((!r.extraArgs && f.pos.length !== argv.length) || f.flags.some((x) => !allowed(x) || denied(x))) return ["flags", false];
	const g = r.pathGlob;
	if (g !== undefined && (f.cwd === null || !globMatch(g, f.cwd) || f.touched.some((t) => t === null || !globMatch(g, t)))) return ["path", false];
	if (!r.net && f.net) return ["net", false];
	if (f.privileged) return ["privileged", false];
	if (f.protW) return ["protW", false];
	if (f.program === "git" && f.pos.includes("push") && f.pos.some((p) => p.startsWith("+") || p.startsWith(":"))) return ["refspec", false];
	return ["allow", true];
}

const describeSubject = (s: Subject) => (s.tool === "bash" ? (s.host ? "[" + s.host + "] " : "") + [s.cmd.program, ...s.cmd.args].join(" ") + " (cwd " + s.cmd.cwd + ")" : s.tool + " " + s.path);

const matchesAgree =
	(e: Env) =>
	([ss, r]: [Subject[], Rule]) => {
		for (const s of ss) {
			const f = features(s, e);
			const ts = matches(r, s, e);
			const model = M.matches(r, f);
			const [branch, implied] = matchBranch(r, f);
			tally("matches", branch, model);
			if (ts !== model || implied !== model)
				throw new Error("ts " + ts + ", model " + model + ", branch " + branch + " implies " + implied + "\n  rule " + JSON.stringify(r) + "\n  subject " + describeSubject(s) + "\n  call " + JSON.stringify(f));
		}
	};

test("matches() agrees with Rules.Matches on parsed bash, ssh and edit/write subjects", () => {
	fc.assert(fc.property(subjectAndRule, matchesAgree(env)), { numRuns: runs });
}, TIMEOUT);

test("matches() agrees with Rules.Matches in the project's live roots", () => {
	fc.assert(fc.property(rootedSubjectAndRule, matchesAgree(rooted)), { numRuns: Math.ceil(runs / 4) });
}, TIMEOUT);

// ---------------------------------------------------------------------------
// contains() vs Rules.Contains
// ---------------------------------------------------------------------------

const literalPrefix = (g: string) => {
	const i = g.search(/[*?]/);
	return i < 0 ? g : g.slice(0, i);
};
/** The expected class: Glob.Contains omits the ".." check, so TS may only say false where the model says true. */
const dotdotClass = (a: Rule, b: Rule, ts: boolean, model: boolean) => !ts && model && a.pathGlob !== undefined && b.pathGlob !== undefined && literalPrefix(b.pathGlob).includes("..");

/** The guard of Rules.Contains that decides, in the model's order. */
function containsBranch(a: Rule, b: Rule): string {
	if (a.effect !== b.effect) return "effect";
	if (a.host !== b.host) return "host";
	if (a.readonly || b.readonly) return "readonly";
	if (a.tool !== "*" && a.tool !== b.tool) return "tool";
	if (b.tool !== "bash" && (a.program || a.argv) && !(b.program || b.argv)) return "file";
	if (a.program !== undefined && a.program !== b.program) return "program";
	const aa = a.argv ?? [];
	const ba = b.argv ?? [];
	if (ba.length < aa.length || aa.some((x, i) => ba[i] !== x)) return "argv";
	return "flags/path/net";
}

test("glob .. class: globContains rejects a .. that Glob.Contains accepts", () => {
	const a: Rule = { effect: "allow", tool: "edit", pathGlob: env.root + "/**" };
	const b: Rule = { effect: "allow", tool: "edit", pathGlob: env.root + "/src/../x" };
	expect([contains(a, b), M.contains(a, b), dotdotClass(a, b, contains(a, b), M.contains(a, b))]).toEqual([false, true, true]);
});

test("contains() agrees with Rules.Contains, apart from the glob .. class", () => {
	const dotted = pair.chain(([a, b]) => fc.boolean().map((d) => [a, d && b.pathGlob ? { ...b, pathGlob: b.pathGlob.replace(env.root, env.root + "/src/..") } : b] as [Rule, Rule]));
	fc.assert(
		fc.property(fc.oneof(pair, pair, dotted), ([a, b]) => {
			const ts = contains(a, b);
			const model = M.contains(a, b);
			if (ts !== model && dotdotClass(a, b, ts, model)) return void tally("contains", "glob ..", model);
			tally("contains", containsBranch(a, b), model);
			if (ts !== model) throw new Error("ts " + ts + ", model " + model + "\n  a " + JSON.stringify(a) + "\n  b " + JSON.stringify(b));
		}),
		{ numRuns: runs },
	);
}, TIMEOUT);

// ---------------------------------------------------------------------------
// checkS3() vs Decide.CheckS3, prepareSave() vs Decide.PrepareSave
// ---------------------------------------------------------------------------

/** checkS3()'s path test, which the model takes as a parameter. */
const confinedOf = (r: Rule) => r.pathGlob !== undefined && r.pathGlob !== "/**" && !within(env.home, r.pathGlob.replace(/\/\*\*$/, ""));
/** Deny lists compare as sets. */
const asSet = (c: Canon | null) => c && { ...c, deny: c.deny && [...new Set(c.deny)].sort() };
const sameRule = (x: Canon | null, y: Canon | null) => JSON.stringify(asSet(x)) === JSON.stringify(asSet(y));
const isDisk = (p: string) => ["mkfs", "wipefs", "fdisk", "sfdisk", "parted", "mkswap", "shutdown", "reboot", "halt", "poweroff"].includes(p) || p.startsWith("mkfs.");

/** The guard of Decide.CheckS3 that decides, in the model's order. */
function s3Branch(r: Rule, confined: boolean, model: Canon | null): string {
	if (r.host !== undefined && r.tool !== "bash") return "hostTool";
	if (r.effect !== "allow") return "notAllow";
	if (r.readonly) return "readonly";
	if (r.host !== undefined && r.pathGlob !== undefined) return "hostPath";
	if (r.tool === "edit" || r.tool === "write") return "file";
	if (r.tool === "*") return "anyTool";
	const p = r.program;
	if (!p) return "noProgram";
	if (isDisk(p) || p === "dd" || p === "init") return "hardDenied";
	if ((SHELLS.has(p) || ["eval", "source", ".", "sudo", "doas", "xargs", "env"].includes(p)) && r.extraArgs) return "shellAny";
	if (!r.extraArgs || dangerFlags(p).length === 0) return "plain";
	if (confined && ["rm", "chmod", "chown", "chgrp", "find"].includes(p)) return "confined";
	return (model?.deny?.length ?? 0) > (r.flags?.deny?.length ?? 0) ? "narrowed" : "dangerKept";
}

test("checkS3() agrees with Decide.CheckS3", () => {
	fc.assert(
		fc.property(fc.oneof(s3Rule, s3Rule, ruleArb, offeredFor(command), offeredFor(edge)), (r) => {
			const t = checkS3(r, env);
			const ts = t.ok && t.rule ? M.canon(t.rule) : null;
			const confined = confinedOf(r);
			const model = M.checkS3(r, confined);
			tally("checkS3", s3Branch(r, confined, model), model !== null);
			if (!sameRule(ts, model)) throw new Error("confined " + confined + "\n  rule  " + JSON.stringify(r) + "\n  ts    " + JSON.stringify(ts) + "\n  model " + JSON.stringify(model));
		}),
		{ numRuns: runs },
	);
}, TIMEOUT);

const SCOPES: Scope[] = ["session", "project", "global"];
const saveCase = allSubjects
	.filter((ss) => ss.length > 0)
	.chain((ss) => fc.tuple(fc.constantFrom(...ss), fc.constantFrom(...SCOPES)))
	.chain(([s, scope]) => fc.tuple(fc.constant(s), fc.constant(scope), fc.oneof(near(s), near(s), s3Rule, ruleArb)));

test("prepareSave() agrees with Decide.PrepareSave", () => {
	fc.assert(
		fc.property(saveCase, ([s, scope, cand]) => {
			const p = prepareSave(scope, cand, s, env);
			const ts = p.rule ? M.canon(p.rule) : null;
			const f = features(s, env);
			const confined = confinedOf(cand);
			// store.ts narrows a project-scope rule whose glob is not inside the root; S3 never changes pathGlob.
			const narrowToRoot = scope === "project" && (cand.pathGlob === undefined || !within(cand.pathGlob.replace(/\/\*\*$/, ""), env.root));
			const model = M.prepareSave(cand, f, confined, narrowToRoot, env.root + "/**");
			const branch = cand.effect !== "allow" ? "notAllow" : f.tool === "bash" && f.onceOnly ? "onceOnly" : M.checkS3(cand, confined) === null ? "S3" : model === null ? "S1" : narrowToRoot ? "savedNarrowed" : "saved";
			tally("prepareSave", branch, model !== null);
			if (!sameRule(ts, model))
				throw new Error("scope " + scope + ", narrowToRoot " + narrowToRoot + ", confined " + confined + "\n  cand  " + JSON.stringify(cand) + "\n  c0    " + describeSubject(s) + "\n  call  " + JSON.stringify(f) + "\n  ts    " + JSON.stringify(ts) + (p.reason ? " (" + p.reason + ")" : "") + "\n  model " + JSON.stringify(model));
		}),
		{ numRuns: runs },
	);
}, TIMEOUT);

// ---------------------------------------------------------------------------
// analyse() vs Decide.DecideN (Decide with exact rules narrowed, SPEC-decidable V20): the deterministic verdict only
// ---------------------------------------------------------------------------

// Gemini review of P1.3, finding 17: never-list paths that no hard rule takes (~/.zshrc, ~/.config/gh), so NeverHit is replayed.
const CALL_PATHS = ["src/a.ts", ".env", "/tmp/a.ts", "~/.ssh/config", "~/.pi/agent/pi-guard.json", "~/.zshrc", "~/.config/gh/hosts.yml", "~bob/x", "../other/x", "README.md", WIDE];
const guardCall: fc.Arbitrary<Call> = fc.oneof(
	{ weight: 3, arbitrary: fc.oneof(command, edge, simple.map((c) => "ssh build-mac '" + c + "'")).map((c) => ({ tool: "bash", input: { command: c } })) },
	{ weight: 1, arbitrary: fc.tuple(fc.constantFrom("edit", "write"), fc.constantFrom(...CALL_PATHS)).map(([tool, p]) => ({ tool, input: { path: p } })) },
	// T24 (V23): lifetime forms, local job forms and the ones refused whatever jobs says, so LifeRefused is replayed.
	{
		weight: 1,
		arbitrary: fc
			.tuple(fc.oneof(command, simple), fc.constantFrom((c: string) => `${c} &`, (c: string) => `nohup ${c}`, (c: string) => `${c} & disown`, (c: string) => `setsid ${c}`, (c: string) => `ssh build-mac '${c} &'`, (c: string) => `${c} & crontab f`))
			.map(([c, wrap]) => ({ tool: "bash", input: { command: wrap(c) } })),
	},
);
/** A real project with two worktrees, beside it and in $TMPDIR, under a fake home: analyse() reads roots from disk. */
const RB = fs.realpathSync(fs.mkdtempSync("/tmp/pi-guard-dafny-roots-"));
const RT = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-dafny-roots-"));
const RP = `${RB}/home/proj`;
const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", ...args], { cwd: RP, stdio: "ignore" });
fs.mkdirSync(`${RP}/src`, { recursive: true });
fs.writeFileSync(`${RP}/src/a.ts`, "a");
git("init", "-q");
git("add", ".");
git("commit", "-qm", "init");
git("worktree", "add", "-q", `${RB}/home/proj-wt`);
git("worktree", "add", "-q", `${RT}/wt`);
afterAll(() => {
	for (const d of [RB, RT]) fs.rmSync(d, { recursive: true, force: true });
});
const ROOTED_DISK: Env = { root: RP, home: `${RB}/home`, cdpath: false, written: new Set(), worktrees: worktreesOf(RP) };
const rootedCall: fc.Arbitrary<Call> = fc.oneof(
	{
		weight: 3,
		arbitrary: fc
			.tuple(fc.constantFrom("", "cd ../proj-wt && ", `cd ${RT}/wt && `), fc.oneof(command, simple), fc.constantFrom("", " a.ts", ` ${RT}/wt/src/a.ts`, " ../proj-wt/src/a.ts", ` > ${RT}/wt/o`))
			.map(([pre, c, w]) => ({ tool: "bash", input: { command: pre + c + w } })),
	},
	{ weight: 1, arbitrary: fc.tuple(fc.constantFrom("edit", "write"), fc.constantFrom(`${RB}/home/proj-wt/a.ts`, `${RT}/wt/src/a.ts`, `${RT}/wt/.git/config`, "src/a.ts")).map(([tool, p]) => ({ tool, input: { path: p } })) },
);

const decisionCase = (env: Env, calls: fc.Arbitrary<Call>) => calls.chain((call) => {
	const ss = prepare(call, { env, cwd: env.root }).subjects;
	const nearE = (s: Subject) => near(s, env);
	const r = ss.length ? fc.oneof(matchRules, fc.constantFrom(...ss).chain(nearE), fc.constantFrom(...ss).chain(nearE)) : matchRules;
	const sometimes = fc.constantFrom(false, false, false, true);
	return fc.record({ call: fc.constant(call), rules: fc.array(r, { maxLength: 4 }), taint: sometimes, untrusted: sometimes, jobs: fc.boolean() });
});
const VERDICT: Record<string, Verdict> = { allow: "Allowed", deny: "Denied", ask: "Asked" };

function builtinFact(s: Subject, env: Env): boolean {
	if (s.tool !== "bash") return !projectFileReview(s.path, env) && (inProject(s.path, env) || scratchFile(s.path, env, s.tool === "write"));
	if (s.host !== undefined) return false;
	const c = s.cmd;
	const tags = tagsOf(c, env);
	if (codeBearingWrite(c, env) || onceOnly(c, tags)) return false;
	return onlySetsDir(c) || tags.has("readonly") || tags.has("scratch-write") ||
		(!tags.has("secret-read") && readableInputs(c, env) && (forgeRead(c, s.envFixed === true, tags, env) || freshWorktree(c, env)));
}

const decisionAgrees =
	(env: Env) =>
	({ call, rules, taint, untrusted, jobs }: { call: Call; rules: Rule[]; taint: boolean; untrusted: boolean; jobs: boolean }) => {
		const monitor = new TraceMonitor(env);
		if (taint) monitor.observe({ tool: "read", path: env.home + "/.ssh/id_ed25519" });
		if (untrusted) monitor.noteUntrusted("web_search", String(call.input.command ?? call.input.path));
		const deps = { env, cwd: env.root, rules, monitor, ...(jobs ? { jobs: true as const } : {}) };
		const a = analyse(call, deps);
		const ts = a.final ? VERDICT[a.final.decision] : "Asked";
		const prep = prepare(call, deps);
		const { parsed, subjects } = prep;
		const unresolved = prep.unresolved !== undefined;
		const own = callEnv(parsed, monitor.fileTrustEnv(env));
		const hardDenied = unresolved
			? false
			: parsed
				? !!hardDenyBash(String(call.input.command ?? ""), parsed, env) || (prep.remotes ?? []).some((r) => !!hardDenyBash(r.script, r.parsed, REMOTE_ENV))
				: !!hardDenyFile((subjects[0] as { path: string }).path, env);
		const q: ModelReq = {
			subjects: [...subjects.map((s) => ({
				f: features(s, own),
				builtin: builtinFact(s, own),
				onlySetsDir: s.tool === "bash" && (s.host ? remoteSetsDir(s.cmd) : onlySetsDir(s.cmd)),
				legacyUnseen: legacyUnseen(s),
			})),
				// Transport subjects participate in HitBy; only expanded commands require allow coverage.
				...(prep.transports ?? []).map(s => ({ f: features(s, own), builtin: true, onlySetsDir: false })),
			],
			unresolved,
			hardDenied,
			monitorDenied: parsed !== undefined && !!monitor.check({ tool: "bash", parsed }),
			parseOk: parsed === undefined || parsed.ok,
			provenance: subjects.some((s) => !!monitor.cameFrom(traceableArgs(s, env))),
			// T24: a job form (every lifetime form local and in-box) and any other lifetime form; jobsOn is deps.jobs.
			outlivesJob: parsed !== undefined && jobFormWhy(parsed) !== undefined && remoteLifetimeWhy(prep) === undefined,
			outlivesOther: lifetimeWhy(prep) !== undefined && !(parsed !== undefined && jobFormWhy(parsed) !== undefined && remoteLifetimeWhy(prep) === undefined),
			jobsOn: jobs,
		};
		const model = M.decide(rules, q);
		tally("decision", (a.final?.stage ?? "pending") + " -> " + model, ts === model);
		if (ts !== model)
			throw new Error("ts " + ts + " (" + (a.final?.stage ?? "pending") + "), model " + model + "\n  call  " + JSON.stringify(call.input) + "\n  rules " + JSON.stringify(rules) + "\n  facts " + JSON.stringify({ ...q, subjects: q.subjects.map((s) => ({ ...s, f: undefined, call: s.f })) }));
		// SPEC-decidable I.owed: owedOf() owes what Decide.OwedOf owes for the same facts.
		const owed = owedOf((a.final ?? a.pending) as Decision, buildRequest(call, prep, env.root));
		const tsOwed = { denied: owed.denied, review: owed.review === "human" };
		const modelOwed = M.owed(rules, q);
		const same = tsOwed.denied === modelOwed.denied && tsOwed.review === modelOwed.review;
		tally("owed", (a.final?.stage ?? "pending") + " -> " + JSON.stringify(modelOwed), same);
		if (!same) throw new Error("owed ts " + JSON.stringify(owed) + ", model " + JSON.stringify(modelOwed) + "\n  call  " + JSON.stringify(call.input) + "\n  rules " + JSON.stringify(rules));
	};

test("analyse() reaches the verdict Decide.Decide gives for the same facts", () => {
	fc.assert(fc.property(decisionCase(env, guardCall), decisionAgrees(env)), { numRuns: runs });
}, TIMEOUT);

test("analyse() reaches the verdict Decide.Decide gives with the project's own worktrees as live roots", () => {
	expect(ROOTED_DISK.worktrees?.length).toBe(2);
	fc.assert(fc.property(decisionCase(ROOTED_DISK, rootedCall), decisionAgrees(ROOTED_DISK)), { numRuns: Math.ceil(runs / 4) });
	expect(ROOTED_DISK.roots?.length).toBeGreaterThanOrEqual(2);
}, TIMEOUT);

test("SPEC-boundary V34 (T22): route.ts bashRoute routes every input as Decide.BashRoute does", () => {
	const STAGES = ["rule", "builtin", "fallback", "jev", "monitor", "provenance", "script-changed", "hard-deny", "deny-rule", "unsupervised", "folder-trust"] as const;
	const input = fc.record({
		decision: fc.constantFrom("allow", "ask", "deny"),
		stage: fc.constantFrom(...STAGES),
		forcedAsk: fc.boolean(),
		hasUI: fc.boolean(),
		approved: fc.boolean(),
		outside: fc.constantFrom(undefined, "net", "remote", "host-only", "publish"),
		walled: fc.boolean(),
		backend: fc.constantFrom(undefined, "seatbelt", "bwrap"),
		paused: fc.boolean(),
		configured: fc.boolean(),
		enabled: fc.boolean(),
		job: fc.boolean(),
	}) as fc.Arbitrary<RouteInput>;
	fc.assert(
		fc.property(input, (i) => {
			const ts = bashRoute(i);
			tally("route", i.decision + " " + ts, ts === M.bashRoute(i));
			if (ts !== M.bashRoute(i)) throw new Error("ts " + ts + ", model " + M.bashRoute(i) + "\n  input " + JSON.stringify(i));
		}),
		{ numRuns: runs },
	);
}, TIMEOUT);

test("SPEC-boundary I.wall, V32 (T22): walls.ts askFromFacts gives the card Decide.WallAsk gives for every combination of facts", () => {
	const facts = fc.record({
		attributed: fc.boolean(),
		write: fc.boolean(),
		absolute: fc.boolean(),
		ungrantable: fc.constantFrom(undefined, "never list: ~/.ssh"),
		folder: fc.constantFrom(undefined, { path: "/r", undo: true }, { path: "/r", undo: false }),
		already: fc.boolean(),
		gitControl: fc.boolean(),
		protectedName: fc.boolean(),
		holderOk: fc.boolean(),
		widerOk: fc.boolean(),
	});
	const kind = (a: ReturnType<typeof askFromFacts>) => ("told" in a ? "told" : a.kind === "protected" ? (a.onceOnly ? "protected-once" : "protected") : `folder-${a.offers.length}`);
	fc.assert(
		fc.property(facts, (f) => {
			const full: WallFacts = { ...f, refused: "/r/x", op: f.write ? "file-write-create" : "file-read-data", path: "/r/x", holder: "/r", wider: "/" };
			const ts = kind(askFromFacts(full));
			tally("wallAsk", ts, ts === M.wallAsk(full));
			if (ts !== M.wallAsk(full)) throw new Error("ts " + ts + ", model " + M.wallAsk(full) + "\n  facts " + JSON.stringify(f));
		}),
		{ numRuns: runs },
	);
}, TIMEOUT);


test("SPEC-boundary I.door, V19 (T23): door/verdict.ts doorFromFacts gives the verdict Decide.DoorVerdictOf gives for every combination of facts", async () => {
	const { DOOR_FACTS, doorFromFacts } = await import("../src/door/verdict.ts");
	// Every combination (2^16): drawn at random, a call passes all thirteen refusing facts once in 8192 draws, so card and
	// run were never drawn in 2000 runs.
	const seen = new Set<string>();
	for (let bits = 0; bits < 1 << DOOR_FACTS.length; bits++) {
		const f = Object.fromEntries(DOOR_FACTS.map((k, i) => [k, ((bits >> i) & 1) === 1])) as Record<(typeof DOOR_FACTS)[number], boolean>;
		const ts = doorFromFacts(f);
		const model = M.doorVerdict(f);
		seen.add(ts);
		tally("doorVerdict", ts, ts === model);
		if (ts !== model) throw new Error("ts " + ts + ", model " + model + "\n  facts " + JSON.stringify(f));
	}
	expect([...seen].sort()).toEqual(["card", "refuse", "run"]);
}, TIMEOUT);

test("SPEC-boundary I.job, I.keep, V23 (T24 P3.2): door/job.ts doorJobFromFacts gives the verdict Decide.DoorJobOf gives for every combination of facts", async () => {
	const { DOOR_FACTS } = await import("../src/door/verdict.ts");
	const { DOOR_JOB_FACTS, doorJobFromFacts } = await import("../src/door/job.ts");
	// Every combination: 2^16 door facts × 2^7 door-job facts × tartOk (2^24).
	const seen = new Set<string>();
	let n = 0;
	for (let bits = 0; bits < 1 << DOOR_FACTS.length; bits++) {
		const door = Object.fromEntries(DOOR_FACTS.map((k, i) => [k, ((bits >> i) & 1) === 1])) as Record<(typeof DOOR_FACTS)[number], boolean>;
		for (let jb = 0; jb < 1 << (DOOR_JOB_FACTS.length + 1); jb++) {
			const f = { door, ...Object.fromEntries(DOOR_JOB_FACTS.map((k, i) => [k, ((jb >> i) & 1) === 1])) } as Parameters<typeof doorJobFromFacts>[0];
			const tartOk = ((jb >> DOOR_JOB_FACTS.length) & 1) === 1;
			const ts = doorJobFromFacts(f, tartOk);
			const model = M.doorJob(f, tartOk);
			seen.add(ts);
			n++;
			if (ts !== model) {
				tally("doorJob", ts, false);
				throw new Error("ts " + ts + ", model " + model + "\n  facts " + JSON.stringify({ ...f, tartOk }));
			}
		}
	}
	tally("doorJob", "all", true);
	expect(n).toBe(1 << 24);
	expect([...seen].sort()).toEqual(["card", "refuse"]);
}, TIMEOUT);

test("SPEC-boundary I.door, V19, V20, V27 (T23 P2.2): door/builtin.ts builtinFromFacts gives the kind Decide.BuiltinVerdictOf gives for every combination of facts", async () => {
	const { BUILTIN_FACTS, builtinFromFacts } = await import("../src/door/builtin.ts");
	// Every combination (2^19): drawn at random, a call passes all eleven refusing facts once in 2048 draws.
	const seen = new Set<string>();
	for (let bits = 0; bits < 1 << BUILTIN_FACTS.length; bits++) {
		const f = Object.fromEntries(BUILTIN_FACTS.map((k, i) => [k, ((bits >> i) & 1) === 1])) as Record<(typeof BUILTIN_FACTS)[number], boolean>;
		const ts = builtinFromFacts(f);
		const model = M.builtinVerdict(f);
		seen.add(ts);
		if (ts !== model) {
			tally("builtinVerdict", ts, false);
			throw new Error("ts " + ts + ", model " + model + "\n  facts " + JSON.stringify(f));
		}
	}
	tally("builtinVerdict", "all", true);
	expect([...seen].sort()).toEqual(["card", "refuse", "run-local", "run-machine", "run-pin", "run-session"]);
}, TIMEOUT);

test("SPEC-boundary I.door, V20, V32 (T23 P2.4): box/sockets.ts socketFromFacts and socketAllowFromFacts give what Decide.SocketAskOf and Decide.SocketAllowed give for every combination", async () => {
	const { SOCKET_FACTS, socketAllowFromFacts, socketFromFacts } = await import("../src/box/sockets.ts");
	const seen = new Set<string>();
	for (let bits = 0; bits < 1 << SOCKET_FACTS.length; bits++) {
		const f = Object.fromEntries(SOCKET_FACTS.map((k, i) => [k, ((bits >> i) & 1) === 1])) as Record<(typeof SOCKET_FACTS)[number], boolean>;
		const ts = socketFromFacts(f);
		const model = M.socketAsk(f);
		seen.add(`${ts.ask}:${ts.session}:${ts.door}`);
		tally("socketAsk", ts.ask, JSON.stringify(ts) === JSON.stringify(model));
		if (JSON.stringify(ts) !== JSON.stringify(model)) throw new Error(`ts ${JSON.stringify(ts)}, model ${JSON.stringify(model)}: ${JSON.stringify(f)}`);
	}
	expect([...seen].sort()).toEqual(["card:false:false", "card:false:true", "card:true:false", "card:true:true", "none:false:false", "told:false:false"]);
	for (let bits = 0; bits < 8; bits++) {
		const f = { answered: (bits & 1) === 1, doorAnswer: (bits & 2) === 2, doorOnly: (bits & 4) === 4 };
		expect([f, socketAllowFromFacts(f)]).toEqual([f, M.socketAllowed(f)]);
	}
}, TIMEOUT);

test("SPEC-decidable I.budget (T23 P2.3): budget.ts fitsBudget gives what Decide.FitsBudget gives with src/budget.ts's limits", async () => {
	const { argBytes, fitsBudget, unshowable, BUDGET_ARGS, BUDGET_BYTES } = await import("../src/budget.ts");
	const seen = new Set<string>();
	// Review P2.3 #13: characters the card cannot show (C0, DEL, C1, BiDi, Cf, Zl, Zp) and ones it shows (tab, newline, CJK).
	const odd = fc.option(fc.constantFrom(0, 0x1b, 0x7f, 0x85, 0x202e, 0x2066, 0x200b, 0x200d, 0xfeff, 0xad, 0xe0041, 0x2028, 0x2029, 9, 10, 0x4e00), { nil: undefined });
	fc.assert(
		fc.property(fc.integer({ min: 0, max: BUDGET_BYTES + 64 }), fc.integer({ min: 1, max: BUDGET_ARGS + 4 }), odd, (len, n, c) => {
			// n words of text, about len bytes in all; the last word may hold one odd character.
			const argv = Array.from({ length: n }, (_, i) => "x".repeat(i === 0 ? Math.max(1, len - 2 * (n - 1)) : 1));
			if (c !== undefined) argv[n - 1] += String.fromCodePoint(c);
			const showable = !argv.some(unshowable);
			const ts = fitsBudget(argv).ok;
			const model = M.fitsBudget(argBytes(argv), argv.length, showable);
			seen.add(`${ts}:${showable}`);
			tally("fitsBudget", String(ts), ts === model);
			if (ts !== model) throw new Error("ts " + ts + ", model " + model + ": " + argBytes(argv) + " bytes, " + argv.length + " words");
		}),
		{ numRuns: runs, examples: [[BUDGET_BYTES, 1, undefined], [BUDGET_BYTES + 1, 1, undefined], [10, BUDGET_ARGS, undefined], [10, BUDGET_ARGS + 1, undefined], [10, 2, 0x202e], [10, 2, 10]] },
	);
	expect([...seen].sort()).toEqual(["false:false", "false:true", "true:true"]);
}, TIMEOUT);

test("SPEC-decidable I.admit, V31 (T23 P2.5): admit.ts admitTool over an admit list gives the admission Decide.AdmitTool gives", async () => {
	const { admitTool } = await import("../src/admit.ts");
	const NAMES = ["read", "grep", "bash", "edit", "write", "ask_user", "job_run", "run_application"];
	const FACTS = ["A", "B"];
	// One value of the model's facts stands for four facts pi records; "builtin" is pi's own shape, which no entry has.
	const identity = (name: string, builtin: boolean, f: string) =>
		builtin ? { name, sourceInfo: { source: "builtin", path: `builtin:${name}` } } : { name, sourceInfo: { source: `npm:${f}`, scope: "user", origin: "package", path: `/a/npm/${f}/index.ts` } };
	const entry = fc.record({ tool: fc.constantFrom(...NAMES), role: fc.constantFrom("plain" as const, "gated" as const), facts: fc.constantFrom(...FACTS) });
	fc.assert(
		fc.property(fc.constantFrom(...NAMES), fc.boolean(), fc.constantFrom(...FACTS), fc.array(entry, { maxLength: 4 }), (name, builtin, f, list) => {
			const ts = admitTool(name, identity(name, builtin, f), list.map((e) => ({ tool: e.tool, source: new RegExp(`^npm:${e.facts}$`), scope: "user" as const, origin: "package" as const, path: `/a/npm/${e.facts}/index.ts`, role: e.role }))).kind;
			const model = M.admitTool(name, builtin, builtin ? "builtin" : f, list);
			tally("admitTool", ts, ts === model);
			if (ts !== model) throw new Error("ts " + ts + ", model " + model + "\n  " + JSON.stringify({ name, builtin, f, list }));
		}),
		{ numRuns: runs },
	);
}, TIMEOUT);
