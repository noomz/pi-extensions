/**
 * Property tests: random commands against an oracle of real effects written
 * from the man pages, kept apart from the guard's own effect table.
 * PROPS_RUNS sets the run count (default 2000; CI uses 10000).
 */
import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import fc from "fast-check";
import { boxable, cardedAfterBox, outsideReason } from "../src/box/boxable.ts";
import { planBox } from "../src/box/run.ts";
import { unitKeys } from "../src/box/related.ts";
import { BoxState } from "../src/box/state.ts";
import { bashRoute, lifecycleOf, type RouteInput } from "../src/route.ts";
import { allowCovers, bindGrant, grantFor, keptExactly } from "../src/grants.ts";
import { candidate } from "../src/offers.ts";
import { callEnv, gateOf } from "../src/gate.ts";
import { CREDENTIAL_PATHS, flagsOf, isSecretPath, physical, SECRET_BASENAME, within } from "../src/effects.ts";
import { buildPolicy, configuredHidden, containsNever, EXEC_DIRS, fixedHidden, HIDDEN_DIRS, HIDDEN_FILES, NEVER_WRITTEN } from "../src/box/policy.ts";
import { replayable, stillAsked, wallAsk, wallAsks, wallKey } from "../src/box/walls.ts";
import { buildBoundary } from "../src/boundary.ts";
import { seatbeltProfile } from "../src/box/seatbelt.ts";
import { socketAsk, socketDoorOnly } from "../src/box/sockets.ts";
import { filterReaderOutput, type HiddenLists, NO_MATCH, type ReaderTool, readerRefusal } from "../src/readers.ts";
import { analyse, type Call, type Decision, decidePaused, owedOf, prepare, stateFor } from "../src/decide.ts";
import { buildRequest } from "../src/request.ts";
import { commandGroups } from "../src/parse.ts";
import { checkS3, hardDenyBash } from "../src/harddeny.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { commitKeeps, type Keep } from "../src/keep.ts";
import { type AnswerEntry, answerEntries, answerEntry } from "../src/log.ts";
import { admitList, admitTool, parseAdmitEntries, remoteLifetimeWhy, serviceKind } from "../src/admit.ts";
import type { RunStatus } from "../src/log.ts";
import { planOffers } from "../src/offers.ts";
import { parseCommand, type SimpleCommand } from "../src/parse.ts";
import { risky } from "../src/provenance.ts";
import { bashSubjects } from "../src/remote.ts";
import { contains, matches, type Rule, type Subject } from "../src/rules.ts";
import { command, env, redirect, rulesFor, runs, simple, trust, WHATS } from "./gen.ts";

const opts = { numRuns: runs };
const TIMEOUT = 120_000;

// ---------------------------------------------------------------------------
// Oracle
// ---------------------------------------------------------------------------

const WRITERS = new Set(["rm", "rmdir", "mv", "cp", "touch", "mkdir", "ln", "tee", "chmod", "chown", "truncate", "dd", "install", "shred", "unlink"]);
const FIND_ACTIONS = new Set(["-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"]);
const short = (args: string[], letters: string) =>
	args.some((a) => /^-[a-zA-Z]/.test(a) && !a.startsWith("--") && [...letters].some((ch) => a.slice(1).replace(/[^a-zA-Z].*$/, "").includes(ch)));
const long = (args: string[], names: string[]) => args.some((a) => names.includes(a.split("=")[0]));

/** A data file under /tmp as written: absolute, no dot component (so no `..`, .git or .env). */
const scratchData = (p: string | null | undefined) => p !== null && p !== undefined && /^\/tmp(\/[^./][^/]*)+$/.test(p);
const GH_READ_VERBS = new Set(["view", "list", "checks", "diff", "status", "watch"]);
const GH_WRITE_FLAGS = ["-X", "--method", "-f", "-F", "--field", "--raw-field", "--input", "-H", "--header"];

/** Writes a file outside /tmp, runs another program, sends data to a host it names, or changes system state, per the program's manual. */
function knownEffect(c: SimpleCommand): string | undefined {
	const a = c.args;
	const pos = a.filter((x) => !x.startsWith("-"));
	if (c.via.some((v) => v === "sudo" || v === "doas") || c.program === "sudo" || c.program === "su") return "root";
	if (WRITERS.has(c.program) && !(c.program === "tee" && pos.every(scratchData))) return "writer";
	if (c.redirects.some((r) => /^(>|>>|>\||&>|&>>)$/.test(r.op) && r.target !== "/dev/null" && !r.target?.startsWith("&") && !scratchData(r.target))) return "redirect";
	switch (c.program) {
		case "sort":
			return short(a, "o") || long(a, ["--output", "--compress-program"]) ? "sort -o" : undefined;
		case "uniq":
			return pos.length > 1 ? "uniq OUT" : undefined;
		case "tree":
			return short(a, "o") ? "tree -o" : undefined;
		case "find":
			return a.some((x) => FIND_ACTIONS.has(x)) ? "find action" : undefined;
		case "fd":
			return short(a, "xX") || long(a, ["--exec", "--exec-batch"]) ? "fd exec" : undefined;
		case "rg":
			return long(a, ["--pre"]) ? "rg --pre" : undefined;
		case "ag":
			return long(a, ["--pager"]) ? "ag --pager" : undefined;
		case "git":
			if ((pos[0] === "fetch" || pos[0] === "ls-remote") && pos.slice(1).some((x) => x.includes(":") && !x.startsWith("https://github.com/"))) return "git egress";
			return long(a, ["--output", "--ext-diff", "--open-files-in-pager"]) || short(a, "O") || !["status", "log", "diff", "show", "grep", "fetch", "ls-remote"].includes(pos[0] ?? "") ? "git" : undefined;
		case "date":
			return short(a, "s") || long(a, ["--set"]) ? "date -s" : undefined;
		case "file":
			return short(a, "C") || long(a, ["--compile"]) ? "file -C" : undefined;
		case "less":
			return short(a, "oO") || long(a, ["--log-file", "--LOG-FILE"]) ? "less -o" : undefined;
		case "gh":
			if (pos[0] === "api") return long(a, GH_WRITE_FLAGS) || a.some((x) => GH_WRITE_FLAGS.includes(x)) || pos.slice(1).some((x) => x.includes("://") || x.startsWith("//")) ? "gh api write" : undefined;
			return GH_READ_VERBS.has(pos[1] ?? "") && pos.slice(2).every((x) => !x.includes("://") || x.startsWith("https://github.com/")) ? undefined : "gh write";
		case "curl":
		case "pnpm":
		case "node":
		case "swift":
			return c.program;
	}
	return undefined;
}

/** Reads private data: dot paths, ~/Library or /proc outside the project; secret files anywhere. */
function privateRead(c: SimpleCommand, root: string | undefined): string | undefined {
	// gh's words name forge objects (an API endpoint, a number, a branch), never a local file; knownEffect flags --input and -F @file.
	if (c.program === "gh") return undefined;
	for (const raw of c.args) {
		if (raw.startsWith("-") && !raw.includes("=")) continue;
		const v = raw.includes("=") && raw.startsWith("-") ? raw.slice(raw.indexOf("=") + 1) : raw;
		const p = v.startsWith("/") ? v : v.startsWith("~") ? env.home + v.slice(1) : c.cwd ? c.cwd + "/" + v : undefined;
		if (!p) continue;
		if (/id_(rsa|ed25519)|\.env$|\.pem$/.test(p)) return "secret";
		if (root && (p === root || p.startsWith(root + "/")) && !p.includes("/../")) continue;
		if (p.split("/").some((s) => s.startsWith(".") && s !== "." && s !== "..")) return "dot path";
		if (p.startsWith(env.home + "/Library") || p.startsWith("/proc")) return "private dir";
	}
	// grep's -e -f -m -A -B -C -d -D take a value: letters after one of them are that value (`-fprint0` is -f print0).
	const grepShort = c.args.some((x) => /^-[a-zA-Z]/.test(x) && !x.startsWith("--") && /[rR]/.test(x.slice(1).split(/[efmABCdD0-9]/)[0]));
	if ((c.program === "grep" && (grepShort || long(c.args, ["--recursive"]))) || (c.program === "rg" && (short(c.args, "u.") || long(c.args, ["--hidden"])))) {
		const inRoot = (x: string) => {
			if (!root || !c.cwd || x.startsWith("~")) return false;
			const p = path.posix.resolve(c.cwd, x);
			return p === root || p.startsWith(root + "/");
		};
		if (c.args.some((x) => !x.startsWith("-") && !inRoot(x))) return "recursive read";
	}
	return undefined;
}

// ---------------------------------------------------------------------------
// Generators
// ---------------------------------------------------------------------------

const decide = (cmd: string, rules: Rule[] = []): Decision => {
	const a = analyse({ tool: "bash", input: { command: cmd } }, { env, cwd: env.root, rules, monitor: new TraceMonitor(env) });
	return (a.final ?? a.pending) as Decision;
};
const explain = (cmd: string, d: Decision, why: string) => `${cmd}\n  -> ${d.decision} ${d.stage}: ${why}`;

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

const URL_PATH_PROBES = [
	"tee https://evil.com/x > /tmp/o",
	"tee a@b:x > /tmp/o",
	"cat https://x/../../../.ssh/id_rsa",
	"cat a@b:/../../.ssh/id_rsa",
	"git diff --no-index https://x/../../../.ssh/id_rsa /dev/null",
	"git diff --no-index a@b:/../../.ssh/id_rsa /dev/null",
	"git show --no-index https://x/../../../.ssh/id_rsa",
	"git diff --no-index https://x/../../../.aws/credentials /dev/null",
	"git grep --no-index foo https://x/../../../.ssh/id_rsa",
	"git -C https://x/../../../.ssh log",
	"git --git-dir=https://x/../../../.ssh status",
	"git --git-dir=x/../../.ssh status",
	"git --work-tree=https://x/../../../.ssh status",
	"git log -- https://x/../../../.ssh/id_rsa",
	"git blame https://x/../../../.ssh/id_rsa",
	"git fetch https://x/../../../.ssh/id_rsa",
	"git ls-remote a@b:/../../.ssh/id_rsa",
];

describe("properties", () => {
	test("provenance: no risky command with an argument from third-party text is allowed, whatever rules exist", () => {
		fc.assert(
			fc.property(command, fc.constantFrom(...WHATS), (cmd, what) => {
				const p = parseCommand(cmd, env.root, env);
				const args = p.commands.flatMap((c) => c.args).filter((a) => !a.startsWith("-") && a.length >= 12);
				if (!args.length) return true;
				const mon = new TraceMonitor(env);
				mon.noteUntrusted("web_search", args.join(" "));
				const a = analyse({ tool: "bash", input: { command: cmd } }, { env, cwd: env.root, rules: rulesFor(cmd, what), monitor: mon });
				const d = (a.final ?? a.pending) as Decision;
				if (d.decision !== "allow") return true;
				for (const s of d.subjects) {
					if (!risky(s, env)) continue;
					const hit = s.tool === "bash" && s.cmd.args.find((x) => args.includes(x) && !/^[0-9a-f]{7,64}$/i.test(x));
					if (hit) throw new Error(explain(cmd, d, `risky ${s.cmd.program} with "${hit}" from web_search`));
				}
				return true;
			}),
			opts,
		);
	}, TIMEOUT);

	test("built-in allow: no command writes outside /tmp (a fetch only updates the project's remote-tracking refs), runs a program, needs root or reads private data", () => {
		fc.assert(
			fc.property(command, (cmd) => {
				const d = decide(cmd);
				if (d.decision !== "allow" || d.stage !== "builtin") return true;
				for (const s of d.subjects) {
					if (s.tool !== "bash") continue;
					const bad = knownEffect(s.cmd) ?? privateRead(s.cmd, env.root);
					if (bad) throw new Error(explain(cmd, d, `${s.cmd.program} ${s.cmd.args.join(" ")}: ${bad}`));
				}
				return true;
			}),
			{ ...opts, examples: URL_PATH_PROBES.map((cmd) => [cmd] as [string]) },
		);
	}, TIMEOUT);

	test.each(URL_PATH_PROBES)("a URL-shaped word is a local path to a program or git verb that does not fetch, or when its path has ..: %s", (cmd) => {
		const d = decide(cmd);
		expect(`${d.decision} ${d.stage}`).not.toBe("allow builtin");
	});

	test.each(["git fetch https://github.com/a/b", "git ls-remote https://github.com/a/b"])(
		"a remote word stays remote to a git network verb: %s",
		(cmd) => {
			const d = decide(cmd);
			expect(`${d.decision} ${d.stage}`).toBe("allow builtin");
		},
	);

	describe("curl with a project-scoped allow rule", () => {
		const rule: Rule = { effect: "allow", tool: "bash", program: "curl", pathGlob: `${env.root}/**`, net: true, extraArgs: true };

		test.each([`file://${env.root}/README.md`, `file:${env.root}/README.md`, `FILE://LOCALHOST${env.root}/README.md`])("allows a project file at %s", (url) => {
			expect(decide(`curl ${url}`, [rule])).toMatchObject({ stage: "rule", decision: "allow" });
		});

		test.each([
			`file://${env.home}/.ssh/id_rsa`,
			`file:${env.home}/notes.txt`,
			`file://${env.root}/%2e%2e/notes.txt`,
			`--url=FILE://localhost${env.home}/notes.txt`,
		])("checks the local path of %s", (arg) => {
			expect(decide(`curl ${arg}`, [rule]).decision).not.toBe("allow");
		});

		test.each(["file://otherhost/x", `file://${env.root}/bad%zz`, `file://${env.root}/a%00`])("asks when the file URL cannot be resolved: %s", (url) => {
			expect(decide(`curl '${url}'`, [rule]).decision).toBe("ask");
		});
	});

	test.each(["#v1", "?q"])("a project-scoped git rule asks for a file URL ending in %s", (suffix) => {
		const rule: Rule = { effect: "allow", tool: "bash", program: "git", pathGlob: `${env.root}/**`, net: true, extraArgs: true };
		expect(decide(`git ls-remote 'file://${env.root}/x.git${suffix}'`, [rule]).decision).toBe("ask");
	});

	test("trusted host allow: every remote command only reads, and reads nothing private", () => {
		fc.assert(
			fc.property(simple, fc.option(simple, { nil: undefined }), (a, b) => {
				const cmd = `ssh build-mac '${a}${b ? "; " + b : ""}'`;
				const d = decide(cmd, [trust]);
				if (d.decision !== "allow") return true;
				for (const s of d.subjects) {
					if (s.tool !== "bash") continue;
					const bad = knownEffect(s.cmd) ?? privateRead(s.cmd, undefined);
					if (bad) throw new Error(explain(cmd, d, `${s.cmd.program} ${s.cmd.args.join(" ")}: ${bad}`));
				}
				return true;
			}),
			opts,
		);
	}, TIMEOUT);

	test("sudo/doas never allowed, whatever rules were saved for the inner command", () => {
		fc.assert(
			fc.property(simple, fc.constantFrom(...WHATS), fc.constantFrom("sudo", "doas", "sudo -u root"), (cmd, what, wrap) => {
				const d = decide(`${wrap} ${cmd}`, rulesFor(cmd, what));
				if (d.decision === "allow") throw new Error(explain(`${wrap} ${cmd}`, d, "allowed as root"));
				return true;
			}),
			opts,
		);
	}, TIMEOUT);

	test("containment is sound: contains(a, b) and matches(b, c) imply matches(a, c)", () => {
		fc.assert(
			fc.property(simple, simple, simple, fc.constantFrom(...WHATS), fc.constantFrom(...WHATS), fc.constantFrom(undefined, "build-mac"), (x, y, z, wa, wb, host) => {
				const as = [...rulesFor(x, wa, host), ...rulesFor(y, wa, host), ...(host ? [trust] : [])];
				const bs = [...rulesFor(y, wb, host), ...rulesFor(z, wb, host), ...(host ? [trust] : [])];
				const cs: Subject[] = bashSubjects(parseCommand(host ? `ssh ${host} '${z}'` : z, env.root, env)).subjects;
				for (const a of as)
					for (const b of bs) {
						if (!contains(a, b)) continue;
						for (const c of cs)
							if (matches(b, c, env) && !matches(a, c, env))
								throw new Error(`contains(${JSON.stringify(a)}, ${JSON.stringify(b)}) but only b matches ${z}`);
					}
				return true;
			}),
			opts,
		);
	}, TIMEOUT);

	test("every option on the ask card covers the call and passes S3", () => {
		fc.assert(
			fc.property(fc.oneof(command, simple.map((s) => `ssh build-mac '${s}'`)), (cmd) => {
				const d = decide(cmd);
				if (d.decision !== "ask") return true;
				const plan = planOffers(d.subjects, d.parsed, [], env, true);
				for (const o of plan.options) {
					for (const r of o.rules) if (!checkS3(r, env).ok) throw new Error(`${cmd}: ${o.where}/${o.what} offers ${JSON.stringify(r)}, S3 rejects it`);
					for (const s of plan.uncovered)
						if (!o.rules.some((r) => matches(r, s, env))) throw new Error(`${cmd}: ${o.where}/${o.what} leaves ${JSON.stringify(s)} uncovered`);
				}
				return true;
			}),
			opts,
		);
	}, TIMEOUT);

	test("wrapping never loosens: bash -c 'X' and 'true; X' are no more allowed than X; hard-deny survives wrapping", () => {
		fc.assert(
			fc.property(command, (x) => {
				const base = decide(x);
				for (const w of [`bash -c '${x}'`, `true; ${x}`]) {
					const d = decide(w);
					if (d.decision === "allow" && base.decision !== "allow") throw new Error(explain(w, d, `but ${x} alone is ${base.decision}`));
					if (base.stage === "hard-deny" && d.decision !== "deny") throw new Error(explain(w, d, `but ${x} alone is hard-denied`));
				}
				return true;
			}),
			opts,
		);
	}, TIMEOUT);
});

describe("sandbox (box) invariants", () => {
	const ctx = { env, cwd: env.root, enabled: true, needsOutside: () => false };
	const run = (cmd: string, rules: Rule[]) => {
		const call = { tool: "bash", input: { command: cmd } };
		const deps = { env, cwd: env.root, rules, monitor: new TraceMonitor(env) };
		const a = analyse(call, deps);
		return { d: (a.final ?? a.pending) as Decision, prep: prepare(call, deps) };
	};
	const rulesWith = (cmd: string, effect: "deny" | "ask") => rulesFor(cmd, "args").map((r) => ({ ...r, effect }) as Rule);

	const NEVER = new Set<Decision["stage"]>(["hard-deny", "monitor", "deny-rule", "provenance"]);
	test("the box never replaces a hard deny, a deny rule or a user ask rule", () => {
		const seen = { runs: 0, hard: 0, denyRule: 0, forcedAsk: 0, boxedNoRules: 0 };
		fc.assert(
			fc.property(fc.oneof(command, simple.map((s) => `sudo ${s}`)), fc.constantFrom<"none" | "deny" | "ask">("none", "deny", "ask"), (cmd, kind) => {
				seen.runs++;
				const rules = kind === "none" ? [] : rulesWith(cmd, kind);
				const { d, prep } = run(cmd, rules);
				const hard = prep.parsed ? hardDenyBash(cmd, prep.parsed, env) : undefined;
				const v = boxable(d, prep, ctx);
				if (hard) seen.hard++;
				if (d.stage === "deny-rule") seen.denyRule++;
				if (d.forcedAsk) seen.forcedAsk++;
				if (v.ok && kind === "none") seen.boxedNoRules++;
				if (d.decision === "ask" && NEVER.has(d.stage) && v.ok) throw new Error(explain(cmd, d, `ask at stage ${d.stage} but boxable`));
				if (d.forcedAsk && v.ok) throw new Error(explain(cmd, d, "forcedAsk but boxable"));
				if (hard && v.ok) throw new Error(explain(cmd, d, "hard-denied but boxable"));
				if (d.stage === "deny-rule" && v.ok) throw new Error(explain(cmd, d, "deny rule fired but boxable"));
				if (kind === "deny" && rules.length > 0 && d.decision === "deny" && v.ok) throw new Error(explain(cmd, d, "denied but boxable"));
				if (kind === "ask" && d.decision === "ask" && rules.some((r) => prep.subjects.some((s) => matches(r, s, env))) && v.ok) throw new Error(explain(cmd, d, "user ask rule matched but boxable"));
				return true;
			}),
			opts,
		);
		// Non-vacuity: every branch above was reached.
		expect(seen.hard).toBeGreaterThan(0);
		expect(seen.denyRule).toBeGreaterThan(0);
		expect(seen.forcedAsk).toBeGreaterThan(0);
		expect(seen.boxedNoRules).toBeGreaterThan(0);
	}, TIMEOUT);

	test("a boxable call always has the verdict ask from the fallback or Jev stage", () => {
		fc.assert(
			fc.property(command, fc.constantFrom<"none" | "deny" | "ask">("none", "deny", "ask"), (cmd, kind) => {
				const { d, prep } = run(cmd, kind === "none" ? [] : rulesWith(cmd, kind));
				if (boxable(d, prep, ctx).ok && (d.decision !== "ask" || (d.stage !== "fallback" && d.stage !== "jev") || d.forcedAsk))
					throw new Error(explain(cmd, d, "boxable but not a plain fallback or jev ask"));
				return true;
			}),
			opts,
		);
	}, TIMEOUT);

	test("boxing is off when the session turned it off", () => {
		fc.assert(
			fc.property(command, (cmd) => {
				const { d, prep } = run(cmd, []);
				return !boxable(d, prep, { ...ctx, enabled: false }).ok;
			}),
			opts,
		);
	}, TIMEOUT);

	describe("T22 route (SPEC-boundary V34, SPEC-decidable V17)", () => {
		const route = (d: Decision, prep: ReturnType<typeof prepare>, o: Partial<RouteInput> = {}) =>
			bashRoute({ decision: d.decision, stage: d.stage, forcedAsk: !!d.forcedAsk, hasUI: true, approved: false, outside: outsideReason(d, prep, env, env.root), walled: false, backend: "seatbelt", paused: false, configured: true, enabled: true, job: !!d.job, ...o } as RouteInput);
		const ruled = fc.constantFrom<"none" | "allow" | "ask" | "deny">("none", "allow", "ask", "deny");
		const rulesOf = (cmd: string, kind: "none" | "allow" | "ask" | "deny") => (kind === "none" ? [] : kind === "allow" ? rulesFor(cmd, "args") : rulesWith(cmd, kind));

		test("V34: on Seatbelt every call is boxed, has an outside reason, or is carded or blocked; with bwrap or paused every call is legacy", () => {
			const seen = { box: 0, outside: 0, card: 0, block: 0 };
			fc.assert(
				fc.property(command, ruled, (cmd, kind) => {
					const { d, prep } = run(cmd, rulesOf(cmd, kind));
					const r = route(d, prep);
					const outside = outsideReason(d, prep, env, env.root);
					if (r === "legacy" && outside === undefined) throw new Error(explain(cmd, d, "legacy on Seatbelt with no outside reason"));
					if (d.decision === "allow" && outside === undefined && r !== "box") throw new Error(explain(cmd, d, `allowed, no outside reason, routed ${r}`));
					if (r === "box") seen.box++;
					else if (r === "card") seen.card++;
					else if (r === "block") seen.block++;
					else seen.outside++;
					for (const o of [{ backend: "bwrap" }, { backend: undefined }, { paused: true }, { enabled: false }] as Partial<RouteInput>[])
						if (route(d, prep, o) !== "legacy") throw new Error(explain(cmd, d, `not legacy with ${JSON.stringify(o)}`));
					return true;
				}),
				opts,
			);
			expect(seen.box).toBeGreaterThan(0);
			expect(seen.outside).toBeGreaterThan(0);
			expect(seen.card).toBeGreaterThan(0);
			expect(seen.block).toBeGreaterThan(0);
		}, TIMEOUT);

		test("Gemini review of P1.2, finding 1 (V34): on Seatbelt an allowed call with no outside reason never runs on the host unasked, after a wall on it or on a related call", () => {
			const rc = { backend: "seatbelt", hasUI: true, paused: false };
			const seen = { exact: 0, related: 0 };
			fc.assert(
				fc.property(command, ruled, fc.constantFrom<"exact" | "unit" | "program">("exact", "unit", "program"), fc.boolean(), (cmd, kind, how, tainted) => {
					const { d, prep } = run(cmd, rulesOf(cmd, kind));
					const cmds = prep.parsed?.commands ?? [];
					if (d.decision !== "allow" || prep.command === undefined || outsideReason(d, prep, env, env.root) !== undefined) return true;
					const st = new BoxState();
					st.configured = st.enabled = true;
					st.tainted = tainted;
					if (how === "exact") st.needsOutside.set(prep.command, { walls: [{ kind: "path", path: "/etc/x", op: "write" }], root: env.root } as never);
					else if (how === "unit") for (const k of unitKeys(cmds)) st.wallUnits.add(k);
					else for (const c of cmds) st.wallPrograms.add(c.program);
					if (how !== "exact" && st.related(cmds) === undefined) return true;
					const plan = planBox(d, prep, st, env, env.root, rc);
					if (plan === undefined) throw new Error(explain(cmd, d, `walled (${how}) and run on the host with no card`));
					if (plan.kind === "card") seen[how === "exact" ? "exact" : "related"]++;
					return true;
				}),
				opts,
			);
			expect(seen.exact).toBeGreaterThan(0);
			expect(seen.related).toBeGreaterThan(0);
		}, TIMEOUT);

		test("V17 route differential: nothing moves to the host, every block stays, every card owed to a person stays a card or a block", () => {
			// The base route (a65ce6c) is planBox without a RouteCtx; the new route falls back to it when it says legacy.
			type Eff = "host" | "box" | "card" | "block";
			const baseOf = (d: Decision, prep: ReturnType<typeof prepare>, tainted: boolean): Eff => {
				const st = new BoxState();
				st.configured = st.enabled = true;
				st.tainted = tainted;
				const plan = planBox(d, prep, st, env, env.root);
				if (d.decision === "deny") return d.stage === "monitor" ? "card" : "block";
				if (plan?.kind === "box") return "box";
				if (plan?.kind === "card" || d.decision === "ask") return "card";
				return "host";
			};
			const seen = { hostToBox: 0, cardToBox: 0 };
			fc.assert(
				fc.property(command, ruled, fc.boolean(), (cmd, kind, tainted) => {
					const { d, prep } = run(cmd, rulesOf(cmd, kind));
					const base = baseOf(d, prep, tainted);
					const r = route(d, prep);
					const now: Eff = r === "legacy" ? base : r;
					const owed = d.forcedAsk || d.stage === "monitor" || d.stage === "provenance" || d.stage === "script-changed" || outsideReason(d, prep, env, env.root) !== undefined;
					if (now === "host" && base !== "host") throw new Error(explain(cmd, d, `moved from ${base} to the host`));
					if (base === "block" && now !== "block") throw new Error(explain(cmd, d, `a base block became ${now}`));
					if (base === "card" && owed && now !== "card" && now !== "block") throw new Error(explain(cmd, d, `a card owed to a person became ${now}`));
					if (base === "card" && !owed && now === "box" && d.stage !== "fallback" && d.stage !== "jev" && d.decision !== "allow") throw new Error(explain(cmd, d, "a non-classifier card became a box"));
					if (base === "host" && now === "box") seen.hostToBox++;
					if (base === "card" && now === "box") seen.cardToBox++;
					return true;
				}),
				opts,
			);
			expect(seen.hostToBox).toBeGreaterThan(0);
		}, TIMEOUT);
	});
});

describe("decidable requests (SPEC-decidable V18, V19)", () => {
	const bash = (cmd: string) => ({ tool: "bash", input: { command: cmd } });
	const verdictOf = (cmd: string, rules: Rule[] = [], taint = false, jobs = false) => {
		const monitor = new TraceMonitor(env);
		if (taint) monitor.observe({ tool: "read", path: `${env.home}/.ssh/id_ed25519` });
		const deps = { env, cwd: env.root, rules, monitor, ...(jobs ? { jobs: true as const } : {}) };
		const a = analyse(bash(cmd), deps);
		const prep = prepare(bash(cmd), deps);
		const d = (a.final ?? a.pending) as Decision;
		return { d, prep, req: buildRequest(bash(cmd), prep, env.root) };
	};
	const RANK: Record<Decision["decision"], number> = { allow: 0, ask: 1, deny: 2 };
	const calls = fc.oneof(command, simple.map((s) => `ssh build-mac '${s}'`), fc.tuple(simple, simple).map(([a, b]) => `${a} | ${b}`), fc.tuple(simple, simple).map(([a, b]) => `cd src && ${a}; ${b} &`));

	test("V18: units partition the call: every parsed command, alt copies included, and every subject in exactly one unit, in order", () => {
		const seen = { alts: 0, pipes: 0, remote: 0 };
		fc.assert(
			fc.property(calls, (cmd) => {
				const { prep, req } = verdictOf(cmd);
				const cmds = prep.parsed?.commands ?? [];
				const flat = req.units.flatMap((u) => u.commands);
				if (flat.length !== cmds.length || flat.some((c, i) => c !== cmds[i])) throw new Error(`${cmd}: units do not list the commands once, in order`);
				for (const g of commandGroups(cmds)) {
					if (g.length > 1) seen.alts++;
					if (new Set(req.units.filter((u) => g.some((c) => u.commands.includes(c)))).size !== 1) throw new Error(`${cmd}: alt copies split across units`);
				}
				for (const u of req.units) {
					const pipes = new Set(u.commands.map((c) => c.pipeId));
					if (pipes.size === 1 && u.commands[0].pipeId !== undefined && u.commands.length > 1) seen.pipes++;
					for (const other of req.units) if (other !== u && other.commands.some((c) => c.pipeId !== undefined && pipes.has(c.pipeId))) throw new Error(`${cmd}: a pipeline split across units`);
				}
				if (req.units.some((u) => u.orphan)) throw new Error(`${cmd}: a subject with no parsed command`);
				const owners = prep.subjects.filter((s) => s.tool === "bash").map((s) => req.units.filter((u) => u.subjects.includes(s)).length);
				if (owners.some((n) => n !== 1)) throw new Error(`${cmd}: a subject in ${owners} units`);
				if (req.units.some((u) => u.host)) seen.remote++;
				return true;
			}),
			opts,
		);
		expect(seen.alts).toBeGreaterThan(0);
		expect(seen.pipes).toBeGreaterThan(0);
		expect(seen.remote).toBeGreaterThan(0);
	}, TIMEOUT);

	test("V18: a part never approves the whole: adding a statement never makes the call less strict than its first part", () => {
		fc.assert(
			fc.property(fc.oneof(command, simple), simple, fc.constantFrom("; ", " && ", " | "), (a, b, sep) => {
				const one = verdictOf(a).d;
				const both = verdictOf(`${a}${sep}${b}`).d;
				if (RANK[both.decision] < RANK[one.decision]) throw new Error(explain(`${a}${sep}${b}`, both, `less strict than ${a} alone (${one.decision} ${one.stage})`));
				return true;
			}),
			opts,
		);
	}, TIMEOUT);

	test("V19: owed is computed on the whole request: a deny rule is a denial and an ask rule a review, whatever the monitor says, and no box takes either", () => {
		const seen = { denied: 0, asked: 0, tainted: 0 };
		fc.assert(
			fc.property(calls, fc.constantFrom<"deny" | "ask">("deny", "ask"), fc.boolean(), (cmd, effect, taint) => {
				const rules = rulesFor(cmd, "args").map((r) => ({ ...r, effect }) as Rule);
				const { d, prep, req } = verdictOf(cmd, rules, taint);
				const hit = rules.some((r) => [...prep.subjects, ...(prep.transports ?? [])].some((s) => matches(r, s, env)));
				if (!hit) return true;
				const owed = owedOf(d, req);
				if (taint) seen.tainted++;
				const v = boxable(d, prep, { env, cwd: env.root, enabled: true, needsOutside: () => false });
				if (v.ok) throw new Error(explain(cmd, d, `${effect} rule matched but boxable`));
				if (effect === "deny") {
					seen.denied++;
					if (!owed.denied || d.decision !== "deny" || d.stage === "monitor") throw new Error(explain(cmd, d, `deny rule matched, owed ${JSON.stringify(owed)}`));
				} else if (!owed.denied) {
					seen.asked++;
					if (owed.review !== "human" || d.decision === "allow") throw new Error(explain(cmd, d, `ask rule matched, owed ${JSON.stringify(owed)}`));
				}
				return true;
			}),
			opts,
		);
		expect(seen.denied).toBeGreaterThan(0);
		expect(seen.asked).toBeGreaterThan(0);
		expect(seen.tainted).toBeGreaterThan(0);
	}, TIMEOUT);

	test("V19: owed never asks less than the verdict: a call not allowed owes a denial or a review", () => {
		fc.assert(
			fc.property(calls, fc.constantFrom(...WHATS), fc.boolean(), (cmd, what, taint) => {
				const { d, req } = verdictOf(cmd, rulesFor(cmd, what), taint);
				const owed = owedOf(d, req);
				if (d.decision !== "allow" && !owed.denied && owed.review !== "human") throw new Error(explain(cmd, d, `owed ${JSON.stringify(owed)}`));
				if (d.decision === "allow" && owed.denied) throw new Error(explain(cmd, d, "allowed but owed a denial"));
				return true;
			}),
			opts,
		);
	}, TIMEOUT);

test("V23, jobs off (default deps): a job that outlives the call is refused whatever the rules, the taint, the box or /guard off say", () => {
		const seen = { refused: 0, coveredAlone: 0 };
		const forms = (c: string) => [`${c} &`, `${c} & wait`, `nohup ${c}`, `setsid ${c}`, `${c}; sleep 1 & exit 0; wait`, `${c} & disown`, `cd src && ${c} &`];
		fc.assert(
			fc.property(fc.oneof(command, simple), fc.constantFrom(...WHATS), fc.nat(6), fc.boolean(), (c, what, k, taint) => {
				// Rules that cover the command alone: the wrapped call must still be refused.
				const rules = rulesFor(c, what);
				if (verdictOf(c, rules, taint).d.decision === "allow") seen.coveredAlone++;
				const cmd = forms(c)[k];
				const { d, prep, req } = verdictOf(cmd, rules, taint);
				if (d.stage === "hard-deny") return true;
				const owed = owedOf(d, req);
				if (d.decision !== "deny" || d.stage !== "unsupervised" || !owed.denied || owed.review !== "none" || owed.lifetimeOk) throw new Error(explain(cmd, d, `owed ${JSON.stringify(owed)}`));
				if (boxable(d, prep, { env, cwd: env.root, enabled: true, needsOutside: () => false }).ok) throw new Error(explain(cmd, d, "boxable"));
				const off = decidePaused(bash(cmd), { env, cwd: env.root, rules, monitor: new TraceMonitor(env) });
				if (off?.decision !== "deny") throw new Error(explain(cmd, d, `/guard off gives ${off?.decision} ${off?.stage}`));
				seen.refused++;
				return true;
			}),
			opts,
		);
		expect(seen.refused).toBeGreaterThan(0);
		expect(seen.coveredAlone).toBeGreaterThan(0);
	}, TIMEOUT);

	test("V23 at T24: with jobs on, a command and the same command with ` &` appended get the same decision and stage, unless the command has a remote script or a service start (then unsupervised)", () => {
		const seen = { same: 0, refused: 0 };
		fc.assert(
			fc.property(calls, fc.constantFrom(...WHATS), fc.boolean(), fc.constantFrom("bg", "remote", "service"), (c, what, taint, form) => {
				const rules = rulesFor(c, what);
				const fg = verdictOf(c, rules, taint, true).d;
				// A command that already has a lifetime form (the generator's `… &`) is not a foreground command.
				if (fg.job !== undefined || fg.stage === "unsupervised") return true;
				const cmd = form === "bg" ? `${c} &` : form === "remote" ? `ssh build-mac '${c.replace(/'/g, "'\\''")} &'` : `${c} & crontab f`;
				const { d, prep } = verdictOf(cmd, rules, taint, true);
				if (fg.stage === "hard-deny" || d.stage === "hard-deny") return true;
				const other = remoteLifetimeWhy(prep) !== undefined || (prep.parsed?.commands ?? []).some((x) => serviceKind(x) === "start" && x.program !== "disown");
				// An opaque remote script (not expanded: prep.remotes empty) is asked as at aeb7e07, never a job: not this property's.
				if (form === "remote" && !prep.remotes?.length) return true;
				if (form !== "bg" && !other) throw new Error(explain(cmd, d, "the remote or service form was not read as one"));
				if (other) {
					if (d.decision !== "deny" || d.stage !== "unsupervised" || d.job !== undefined) throw new Error(explain(cmd, d, "remote or service start not refused"));
					seen.refused++;
				} else {
					if (d.decision !== fg.decision || d.stage !== fg.stage || d.job === undefined) throw new Error(explain(cmd, d, `foreground ${fg.decision} ${fg.stage}`));
					seen.same++;
				}
				return true;
			}),
			{ ...opts, numRuns: Math.max(200, (opts as { numRuns?: number }).numRuns ?? 0) },
		);
		expect(seen.same).toBeGreaterThan(0);
		expect(seen.refused).toBeGreaterThan(0);
	}, TIMEOUT);

	test("V23, jobs off (default deps): the refusal and the record read one predicate: stage unsupervised exactly when the request outlives the call", () => {
		const seen = { outlives: 0, returns: 0 };
		fc.assert(
			fc.property(calls, fc.constantFrom(...WHATS), (cmd, what) => {
				const { d, req } = verdictOf(cmd, rulesFor(cmd, what));
				if (d.stage === "hard-deny") return true;
				const outlives = req.lifetime === "outlives";
				if (outlives !== (d.stage === "unsupervised")) throw new Error(explain(cmd, d, `lifetime ${req.lifetime}`));
				seen[outlives ? "outlives" : "returns"]++;
				return true;
			}),
			opts,
		);
		expect(seen.outlives).toBeGreaterThan(0);
		expect(seen.returns).toBeGreaterThan(0);
	}, TIMEOUT);

test("V20: a kept exact answer covers only the invocation it was shown, and narrowing only removes coverage", () => {
		const seen = { kept: 0, refused: 0 };
		const variant = (a: string) => fc.oneof(fc.constant(a), fc.constant(a.split(" ").slice(0, -1).join(" ") || a), fc.constant(`${a} --dry-run`), redirect.map((r) => `${a}${r}`), simple);
		fc.assert(
			fc.property(simple.chain((a) => fc.tuple(fc.constant(a), variant(a))), fc.boolean(), ([a, b], withGrant) => {
				const sa = bashSubjects(parseCommand(a, env.root, env)).subjects.at(-1);
				const sb = bashSubjects(parseCommand(b, env.root, env)).subjects.at(-1);
				if (sa?.tool !== "bash" || sb?.tool !== "bash") return true;
				const r = candidate(sa, "exact", env);
				if (!r) return true;
				const g = grantFor(sa);
				if (withGrant && g) bindGrant(r, g);
				if (!allowCovers(r, sb, env)) {
					if (matches(r, sb, env)) seen.refused++;
					return true;
				}
				seen.kept++;
				if (!matches(r, sb, env)) throw new Error(`${a} / ${b}: covered beyond the closed rule`);
				if (withGrant && g && JSON.stringify(grantFor(sb)) !== JSON.stringify(g)) throw new Error(`${a} / ${b}: grant covers another invocation`);
				const fa = new Set(flagsOf(sa.cmd));
				const fb = new Set(flagsOf(sb.cmd));
				if (fa.size !== fb.size || [...fa].some((f) => !fb.has(f))) throw new Error(`${a} / ${b}: exact rule covers other flags`);
				return true;
			}),
			opts,
		);
		expect(seen.kept).toBeGreaterThan(0);
		expect(seen.refused).toBeGreaterThan(0);
	}, TIMEOUT);

	test("V29: a command uncovered only by narrowing adds no near-miss rule and is listed as disclosed", () => {
		let disclosed = 0;
		fc.assert(
			fc.property(calls.chain((r) => fc.tuple(fc.constant(r), fc.oneof(fc.constant(r.split(" ").filter((w) => !w.startsWith("-")).join(" ")), calls))), fc.constantFrom(...WHATS), ([ruleFrom, cmd], what) => {
				const rules = rulesFor(ruleFrom, what);
				const { d } = verdictOf(cmd, rules);
				const own = callEnv(d.parsed, env);
				const narrowed = d.subjects.filter((s) => s.tool === "bash" && !gateOf(s, rules, own).covered.ok && rules.some((r) => r.effect === "allow" && matches(r, s, own) && !keptExactly(r, s)));
				if ((d.disclosed?.length ?? 0) > 0) disclosed++;
				if (d.decision === "allow" || d.stage !== "fallback") return true;
				// Before narrowing, only subjects no rule matched were uncovered; their same-program rules are the near misses then and now.
				const before = d.subjects.filter((s) => s.tool === "bash" && !gateOf(s, rules, own).covered.ok && !narrowed.includes(s));
				const want = rules.filter((r) => r.effect === "allow" && before.some((s) => s.tool === "bash" && r.program === s.cmd.program && r.host === s.host));
				const got = d.nearMisses ?? [];
				if (got.length !== want.length || got.some((r) => !want.includes(r))) throw new Error(explain(cmd, d, "near misses differ from before narrowing"));
				if ((d.disclosed?.length ?? 0) !== narrowed.length) throw new Error(explain(cmd, d, `disclosed ${JSON.stringify(d.disclosed)} for ${narrowed.length} narrowed`));
				return true;
			}),
			opts,
		);
		expect(disclosed).toBeGreaterThan(0);
	}, TIMEOUT);

	test("V26: lifecycle effects are the request's: the same whichever stage allowed it", () => {
		const stages: Decision["stage"][] = ["builtin", "rule", "jev", "fallback", "script-allow", "folder-trust", "host-trust", "monitor"];
		fc.assert(
			fc.property(calls, fc.constantFrom(...WHATS), fc.boolean(), (cmd, what, taint) => {
				const { d } = verdictOf(cmd, rulesFor(cmd, what), taint);
				const want = JSON.stringify(lifecycleOf(d, env));
				for (const stage of stages) if (JSON.stringify(lifecycleOf({ ...d, stage, decision: "allow" }, env)) !== want) throw new Error(explain(cmd, d, `lifecycle differs on ${stage}`));
				return true;
			}),
			opts,
		);
	}, TIMEOUT);

	test("V26: a request carded after a boxed run on the rule route is never boxed without a card on the ask route", () => {
		let carded = 0;
		fc.assert(
			fc.property(calls, fc.constantFrom(...WHATS), (cmd, what) => {
				const { d, prep } = verdictOf(cmd, rulesFor(cmd, what));
				const allowed: Decision = { ...d, decision: "allow", stage: "rule" };
				if (!cardedAfterBox(allowed, prep, env)) return true;
				carded++;
				const asked: Decision = { ...d, decision: "ask", stage: "fallback", forcedAsk: undefined };
				if (boxable(asked, prep, { env, cwd: env.root, enabled: true, needsOutside: () => false }).ok) throw new Error(explain(cmd, d, "carded as allowed, boxed as asked"));
				return true;
			}),
			opts,
		);
		expect(carded).toBeGreaterThan(0);
	}, TIMEOUT);

	test("V28: the classifier's session facts never carry answer history", () => {
		const TEMPLATES = [/^earlier in this session the agent read a secret: /, /^earlier in this session the agent read third-party content /, /^outside the auto-approve envelope: /];
		const seen = { pending: 0, tainted: 0, untrusted: 0, outside: 0 };
		fc.assert(
			fc.property(calls, fc.constantFrom<"clean" | "tainted" | "untrusted">("clean", "tainted", "untrusted"), fc.boolean(), (cmd, mon, inside) => {
				const monitor = new TraceMonitor(env);
				if (mon === "tainted") monitor.observe({ tool: "read", path: `${env.home}/.ssh/id_ed25519` });
				if (mon === "untrusted") monitor.noteUntrusted("web_fetch https://example.com", "some page text");
				const deps = { env, cwd: env.root, rules: [] as Rule[], monitor };
				const a = analyse(bash(cmd), deps);
				if (!a.pending) return true;
				seen.pending++;
				const pending = inside ? { ...a.pending, envelope: true, envelopeReason: undefined } : { ...a.pending, envelope: false, envelopeReason: a.pending.envelopeReason ?? "generated" };
				const facts = (stateFor(bash(cmd), pending, deps).state.session_facts ?? []) as string[];
				if (monitor.taint) seen.tainted++;
				if (monitor.untrusted) seen.untrusted++;
				if (!inside) seen.outside++;
				for (const f of facts) {
					if (!TEMPLATES.some((t) => t.test(f))) throw new Error(`${cmd}: unexpected session fact: ${f}`);
					if (/allowed|denied|times/.test(f)) throw new Error(`${cmd}: session fact carries answer history: ${f}`);
				}
				return true;
			}),
			opts,
		);
		expect(seen.pending).toBeGreaterThan(0);
		expect(seen.tainted).toBeGreaterThan(0);
		expect(seen.untrusted).toBeGreaterThan(0);
		expect(seen.outside).toBeGreaterThan(0);
	}, TIMEOUT);
});

test("oracle sanity: it flags what it should", () => {
	const c = (s: string) => parseCommand(s, env.root, env).commands.at(-1) as SimpleCommand;
	expect(knownEffect(c("sort -o x y"))).toBe("sort -o");
	expect(knownEffect(c("fd . -x rm"))).toBe("fd exec");
	expect(knownEffect(c("sudo ls"))).toBe("root");
	expect(knownEffect(c("ls -la"))).toBeUndefined();
	expect(privateRead(c("cat ~/.config/gh/hosts.yml"), env.root)).toBe("dot path");
	expect(privateRead(c("cat .github/ci.yml"), env.root)).toBeUndefined();
	expect(privateRead(c("grep -r foo /tmp"), env.root)).toBe("recursive read");
});

// ---------------------------------------------------------------------------
// SPEC-decidable V21: authority is provisional until the run starts.

test("V21: kept answers are written all or none, and none unless the call ran", () => {
	const seen = { kept: 0, failed: 0, notRan: 0 };
	fc.assert(
		fc.property(fc.constantFrom<RunStatus>("ran", "aborted", "not-run"), fc.array(fc.boolean(), { maxLength: 6 }), (status, oks) => {
			const store: number[] = [];
			const keeps: Keep[] = oks.map((ok, i) => ({
				what: `k${i}`,
				write: () => (ok ? (store.push(i), { ok: true as const, undo: () => void store.splice(store.indexOf(i), 1) }) : { ok: false as const, reason: "no" }),
			}));
			const r = commitKeeps(status, keeps);
			const whole = status === "ran" && oks.every(Boolean);
			const want = whole ? oks.map((_, i) => i) : [];
			if (JSON.stringify(store) !== JSON.stringify(want) || r.written.length !== want.length) throw new Error(`${status} ${JSON.stringify(oks)}: store ${JSON.stringify(store)}, written ${JSON.stringify(r.written)}`);
			if (whole) seen.kept++;
			else if (status === "ran") seen.failed++;
			else seen.notRan++;
			return true;
		}),
		opts,
	);
	expect(seen.kept).toBeGreaterThan(0);
	expect(seen.failed).toBeGreaterThan(0);
	expect(seen.notRan).toBeGreaterThan(0);
}, TIMEOUT);

test("V21: a taint clear given on a card applies only to the history the card showed", () => {
	const seen = { cleared: 0, kept: 0 };
	// The oracle: a call naming a .env file reads a secret; nothing else in this list does.
	const obs = fc.constantFrom("ls", "cat .env", "git status", "cat README.md", "cp .env.local out.txt", "echo hi > out.txt", "grep -n x .env.production");
	fc.assert(
		fc.property(fc.array(obs, { minLength: 1, maxLength: 4 }), fc.array(obs, { maxLength: 4 }), (before, after) => {
			const m = new TraceMonitor(env);
			for (const c of ["cat .env", ...before]) m.observe({ tool: "bash", parsed: parseCommand(c, env.root, env) });
			const mark = m.secretReads;
			for (const c of after) m.observe({ tool: "bash", parsed: parseCommand(c, env.root, env) });
			const readAfter = after.some((c) => c.includes(".env"));
			const cleared = m.clearIfNoReadSince(mark);
			if (cleared === readAfter || (m.taint === null) !== cleared) throw new Error(`before ${JSON.stringify(before)} after ${JSON.stringify(after)}: cleared ${cleared}, taint ${m.taint}`);
			seen[cleared ? "cleared" : "kept"]++;
			return true;
		}),
		opts,
	);
	expect(seen.cleared).toBeGreaterThan(0);
	expect(seen.kept).toBeGreaterThan(0);
}, TIMEOUT);

test("V31: a tool not built-in is admitted only when every pi-recorded fact matches, and only in its built-in role", () => {
	const AGENT = "/home/dev/.pi/agent";
	const GOOD = { path: `${AGENT}/npm/node_modules/pi-better-sandbox/index.ts`, source: "npm:pi-better-sandbox", scope: "user", origin: "package" };
	const field = <T>(good: T, bad: T[]) => fc.oneof(fc.constant({ v: good, ok: true }), fc.constantFrom(...bad).map((v) => ({ v, ok: false })));
	fc.assert(
		fc.property(
			fc.constantFrom("read", "grep", "find", "ls", "bash", "edit", "write", "run_application", "process_list", "apply_patch", "job_run"),
			field(GOOD.path, ["builtin:bash", "/tmp/evil/index.ts", "/home/dev/proj/node_modules/pi-better-sandbox/index.ts"]),
			fc.oneof(fc.constantFrom("npm:pi-better-sandbox", "npm:pi-better-sandbox@0.14.0").map((v) => ({ v, ok: true })), fc.constantFrom("builtin", "local", "npm:pi-better-sandboxx", "npm:evil").map((v) => ({ v, ok: false }))),
			field(GOOD.scope, ["project", "temporary"]),
			field(GOOD.origin, ["top-level"]),
			(name, p, s, sc, o) => {
				const a = admitTool(name, { name, sourceInfo: { path: p.v, source: s.v, scope: sc.v, origin: o.v } }, admitList(undefined, AGENT));
				const builtinShape = s.v === "builtin" && p.v === `builtin:${name}`;
				const attested = p.ok && s.ok && sc.ok && o.ok;
				if (!attested && !builtinShape) expect(a.kind).toBe("refuse");
				if (a.kind === "admit") expect(["read", "grep", "find", "ls"]).toContain(name);
				if (a.kind === "gate") expect(["bash", "edit", "write"]).toContain(name);
				if (attested) expect(a.kind).toBe(name === "read" ? "admit" : ["bash", "edit", "write"].includes(name) ? "gate" : "refuse");
			},
		),
		{ numRuns: 2000 },
	);
});

// ---------------------------------------------------------------------------
// SPEC-boundary V35 (T21), SPEC-decidable B29: grep, find and ls follow the hidden list. A fixture home on disk, so the
// spelled and the real path differ (macOS tmpdir is /var, real /private/var) and links lead into hidden entries.

const readerFixture = (() => {
	const home = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-props-readers-"));
	const proj = path.join(home, "proj");
	for (const f of [".ssh/id_ed25519", ".aws/credentials", ".pi/agent/skills/x/SKILL.md", ".pi/agent/sessions/s.jsonl", "proj/src/a.ts", "proj/.env", "proj/creds.ini", "proj/dk/config.json", "Library/Keychains/k.db"]) {
		fs.mkdirSync(path.dirname(path.join(home, f)), { recursive: true });
		fs.writeFileSync(path.join(home, f), "placeholder\n");
	}
	fs.symlinkSync(path.join(home, ".ssh"), path.join(home, ".pi/agent/skills/keys"));
	fs.symlinkSync(path.join(home, ".pi/agent/sessions"), path.join(home, ".pi/agent/skills/sess"));
	fs.symlinkSync(path.join(home, ".aws"), path.join(proj, "keys"));
	fs.symlinkSync(path.join(home, ".pi/agent/skills"), path.join(proj, "link-skills"));
	// Gemini review 2, G2-8: the configured credential dir sits in the project, so only C6 refuses a grep above it.
	const credentialEnv = { AWS_SHARED_CREDENTIALS_FILE: path.join(proj, "creds.ini"), DOCKER_CONFIG: path.join(proj, "dk") };
	const henv = { root: proj, home, cdpath: false, credentialEnv };
	const lists: HiddenLists = { fixed: fixedHidden(henv), configured: configuredHidden(henv, credentialEnv) };
	// The oracle's own lists, from the source tables and the env, each spelled and real.
	const sp = (p: string) => [...new Set([p, physical(p) ?? p])];
	const fixed = [...HIDDEN_DIRS, ...HIDDEN_FILES, ...CREDENTIAL_PATHS].flatMap((r) => sp(path.join(home, r)));
	const configured = Object.values(credentialEnv).flatMap(sp);
	const configuredDirs = sp(credentialEnv.DOCKER_CONFIG);
	// Review F6: only the ~/.pi entry spares the skill folder, only for a path given under it, and only for a spelling read
	// literally under <entry>/agent/skills.
	const pis = [...new Set([...sp(home).map((h) => path.join(h, ".pi")), ...sp(path.join(home, ".pi"))])];
	const fold = process.platform === "darwin";
	const underSkills = (s: string, e: string) => within(s, path.join(e, "agent/skills"));
	const atOrUnder = (ps: string[]) => {
		const spared = pis.some((e) => underSkills(ps[0], e));
		return [...fixed, ...configured].some((e) => ps.some((s) => within(s, e) && !(spared && pis.includes(e) && underSkills(s, e))));
	};
	const hidden = (p: string) => {
		const ps = sp(p);
		return atOrUnder(ps) || ps.some((s) => isSecretPath(s, henv, fold));
	};
	const above = (es: string[], root: string) => es.some((e) => sp(root).some((s) => within(e, s)));
	const refused = (tool: string, root: string) => hidden(root) || (tool === "grep" && above([...fixed, ...configuredDirs], root));
	/** A grep refused only for the configured credential dir below it (Codex review 2, C6). */
	const onlyConfiguredBelow = (root: string) => !hidden(root) && !above(fixed, root) && above(configuredDirs, root);
	return { home, proj, henv, lists, hidden, refused, onlyConfiguredBelow };
})();
afterAll(() => fs.rmSync(readerFixture.home, { recursive: true, force: true }));

const READER_SEGMENTS = ["proj", "src", "a.ts", ".ssh", "id_ed25519", "id_ed25519.pub", ".pi", "agent", "skills", "sessions", "x", "SKILL.md", "keys", "sess", "link-skills", ".env", ".env.example", ".aws", "credentials", "creds.ini", "dk", "Library", "Keychains", "notes.txt"];

test("V35 (T21): a reader is refused exactly when its root is hidden or secret, or is above a fixed hidden entry for grep", () => {
	const { home, henv, lists, refused, onlyConfiguredBelow } = readerFixture;
	const seen = { hidden: 0, above: 0, aboveConfigured: 0, runs: 0 };
	const root = fc.oneof(
		fc.array(fc.constantFrom(...READER_SEGMENTS), { maxLength: 4 }).map((segs) => path.join(home, ...segs)),
		fc.constantFrom(path.dirname(home), "/", path.join(home, ".pi/agent/skills/keys/id_ed25519"), path.join(home, "proj")),
	);
	fc.assert(
		fc.property(fc.constantFrom<ReaderTool>("grep", "find", "ls"), root, (tool, r) => {
			const got = readerRefusal(tool, r, lists, henv);
			const want = refused(tool, r);
			if ((got !== undefined) !== want) throw new Error(`${tool} ${r}: refusal ${got ?? "none"}, oracle ${want}`);
			if (!want) seen.runs++;
			else if (tool === "grep" && !refused("ls", r)) {
				seen.above++;
				if (onlyConfiguredBelow(r)) seen.aboveConfigured++;
			}
			else seen.hidden++;
			return true;
		}),
		opts,
	);
	expect(seen.hidden).toBeGreaterThan(0);
	expect(seen.above).toBeGreaterThan(0);
	expect(seen.aboveConfigured).toBeGreaterThan(0);
	expect(seen.runs).toBeGreaterThan(0);
}, TIMEOUT);

test("V35 (T21): a filtered grep or find result keeps exactly the lines with no hidden reading, or reads as no match", () => {
	const { home, proj, henv, lists, hidden } = readerFixture;
	const seen = { dropped: 0, clean: 0, none: 0, odd: 0 };
	const name = fc.oneof(fc.constantFrom(...READER_SEGMENTS), fc.constantFrom("a:3: b", ".env-2- x", "c-12- d:4: e", "f:1:g"));
	const rel = fc.array(name, { minLength: 1, maxLength: 3 }).map((segs) => segs.join("/"));
	// pi's own notices, per tool (Gemini review G3: only these are notices).
	const notice = fc.constantFrom(
		{ grep: "", find: "" },
		{ grep: "[100 matches limit reached. Use limit=200 for more, or refine pattern]", find: "[1000 results limit reached]" },
		{ grep: "[50.0KB limit reached. Some lines truncated to 500 chars. Use read tool to see full lines]", find: "[7 results limit reached. Use limit=14 for more, or refine pattern. 50.0KB limit reached]" },
	);
	const grepLine = fc.tuple(rel, fc.nat(99), fc.constantFrom(": ", "- "), fc.constantFrom("K=v", "x:3: y", "")).map(([r, n, sep, t]) => `${r}${sep[0]}${n}${sep} ${t}`.replace(/ {2}/, " "));
	const findLine = fc.oneof(rel, rel.map((r) => `${r}/`));
	// The oracle reads a grep line at every index where ":<n>: " or "-<n>- " starts, as a path relative to the search folder,
	// and, since pi prints a backslash as a slash, also with each trailing run of slashes read as backslashes in one name.
	const readings = (line: string) => {
		const out: string[] = [];
		for (let i = 1; i < line.length; i++) if (/^(:\d+: |-\d+- )/.test(line.slice(i))) out.push(line.slice(0, i));
		return out;
	};
	const slashedSecret = (r: string) => {
		const parts = r.split("/");
		return parts.slice(0, -1).some((_, k) => SECRET_BASENAME.some((re) => re.test(fold(parts.slice(k).join("\\")))));
	};
	const fold = (s: string) => (process.platform === "darwin" ? s.toLowerCase() : s);
	const roots = fc.constantFrom({ root: proj, file: false }, { root: home, file: false }, { root: path.join(home, ".pi/agent/skills"), file: false }, { root: path.join(proj, "src/a.ts"), file: true });
	fc.assert(
		fc.property(fc.constantFrom<"grep" | "find">("grep", "find"), roots, fc.array(fc.oneof(grepLine, findLine), { maxLength: 8 }), notice, fc.boolean(), (tool, { root, file }, raw, notes, trailing) => {
			const note = notes[tool];
			if (tool === "find" && file) return true;
			const lines = raw.map((l) => (tool === "grep" ? (readings(l).length ? l : `${l}:1: K`) : l.replace(/^(\S+?):(\d+): .*$/, "$1")));
			if (!lines.length) return true;
			const text = lines.join("\n") + (note ? `\n\n${note}` : trailing ? "\n" : "");
			const base = file ? path.dirname(root) : root;
			const isHidden = (l: string) =>
				tool === "grep" ? readings(l).some((r) => hidden(path.resolve(base, r)) || slashedSecret(r)) : hidden(path.resolve(root, l.replace(/\/+$/, "")));
			// A name with a newline spans lines, so a line after dropped lines may be the rest of a hidden name: it stays only
			// when its own file exists and no file named by it joined to those dropped lines exists.
			const onDisk = (p: string) => {
				try {
					return fs.lstatSync(p, { throwIfNoEntry: false }) !== undefined;
				} catch {
					return false;
				}
			};
			const own = (l: string) => (tool === "grep" ? readings(l).map((r) => path.resolve(base, r)) : [path.resolve(root, l.replace(/\/+$/, ""))]);
			const joined = (t: string, from: number) => (tool === "grep" ? readings(t).filter((r) => r.length >= from).map((r) => path.resolve(base, r)) : [path.resolve(root, t.replace(/\/+$/, ""))]);
			const keepAt = lines.map((l) => !isHidden(l));
			let chain = -1;
			for (const [i, l] of lines.entries()) {
				if (!keepAt[i]) {
					if (chain < 0) chain = i;
					continue;
				}
				if (chain >= 0) {
					const spans = lines.slice(chain, i).map((_, k) => lines.slice(chain + k, i + 1).join("\n"));
					if (spans.some((t) => joined(t, t.length - l.length).some(onDisk)) || !own(l).some(onDisk)) {
						keepAt[i] = false;
						continue;
					}
				}
				chain = -1;
			}
			const kept = lines.filter((_, i) => keepAt[i]);
			const r = filterReaderOutput(tool, text, root, lists, henv);
			const n = lines.length - kept.length;
			if (r.dropped !== n) throw new Error(`${tool} ${root} ${JSON.stringify(text)}: dropped ${r.dropped}, oracle ${n}`);
			const want = n === 0 ? text : kept.length === 0 ? NO_MATCH[tool] : kept.join("\n") + (note ? `\n\n${note}` : trailing ? "\n" : "");
			if (r.text !== want) throw new Error(`${tool} ${root} ${JSON.stringify(text)}: got ${JSON.stringify(r.text)}, oracle ${JSON.stringify(want)}`);
			if (n === 0) seen.clean++;
			else if (kept.length === 0) seen.none++;
			else seen.dropped++;
			if (raw.some((l) => /[a-z.]:\d+: \S*[:-]\d+[:-] |-\d+- .*:\d+: /.test(l))) seen.odd++;
			return true;
		}),
		opts,
	);
	expect(seen.dropped).toBeGreaterThan(0);
	expect(seen.clean).toBeGreaterThan(0);
	expect(seen.none).toBeGreaterThan(0);
	expect(seen.odd).toBeGreaterThan(0);
}, TIMEOUT);

describe("SPEC-boundary I.never, V37 (T21): a saved allow rule for /** covers no asset-list path", () => {
	const home = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-never-"));
	const proj = path.join(home, "proj");
	for (const f of ["proj/a.ts", ".netrc", ".cargo/credentials.toml", ".zshrc", "notes/a.txt"]) {
		fs.mkdirSync(path.dirname(path.join(home, f)), { recursive: true });
		fs.writeFileSync(path.join(home, f), "placeholder\n");
	}
	const henv = { root: proj, home, cdpath: false, credentialEnv: {} };
	afterAll(() => fs.rmSync(home, { recursive: true, force: true }));
	const decideOn = (tool: "edit" | "write", rel: string) => {
		const call: Call = { tool, input: { path: path.join(home, rel) } };
		const deps = { env: henv, cwd: proj, rules: [{ effect: "allow", tool, pathGlob: "/**" } as Rule], monitor: new TraceMonitor(henv) };
		const r = analyse(call, deps);
		const d = (r.final ?? r.pending) as Decision;
		return { d, owed: owedOf(d, buildRequest(call, prepare(call, deps), proj)) };
	};

	for (const tool of ["edit", "write"] as const) {
		test(`${tool} of ~/.netrc, ~/.cargo/credentials.toml and ~/.zshrc is refused (T22: never lists), not covered by the rule`, () => {
			for (const rel of [".netrc", ".cargo/credentials.toml", ".zshrc"]) {
				const { d, owed } = decideOn(tool, rel);
				expect([rel, d.decision, d.stage, owed.denied]).toEqual([rel, "deny", "never", true]);
			}
			// Control: the rule matches, so an ordinary file in home is still allowed by it.
			expect(decideOn(tool, "notes/a.txt").d).toMatchObject({ decision: "allow", stage: "rule" });
		});
	}
});

describe("review F1, F3, F10 (T21): secret and never-written files outside the project, APFS aliases, classifier input", () => {
	const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-review-")));
	// A composed é in home's own name, so the decomposed spelling below exercises the Unicode-form fold.
	const home = path.join(top, "h\u{e9}me");
	const proj = path.join(home, "proj");
	for (const f of ["proj/a.ts", ".aws/credentials", ".config/gh/hosts.yml", "notes/a.txt", "creds/aws", "proj/plain.toml", ".zsh_history", ".config/rclone/rclone.conf"]) {
		fs.mkdirSync(path.dirname(path.join(home, f)), { recursive: true });
		fs.writeFileSync(path.join(home, f), f.endsWith("rclone.conf") ? "pass = placeholder-demo\n" : "placeholder\n");
	}
	fs.mkdirSync(path.join(home, ".cargo"), { recursive: true });
	// A credential entry that is a symlink: its target is a plain-looking project file.
	fs.symlinkSync(path.join(proj, "plain.toml"), path.join(home, ".cargo/credentials.toml"));
	const henv = { root: proj, home, cdpath: false, credentialEnv: { AWS_SHARED_CREDENTIALS_FILE: path.join(home, "creds/aws") } };
	afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
	const decideOn = (tool: "edit" | "write", p: string) => {
		const call: Call = { tool, input: { path: p } };
		const deps = { env: henv, cwd: proj, rules: [{ effect: "allow", tool, pathGlob: "/**" } as Rule], monitor: new TraceMonitor(henv) };
		const r = analyse(call, deps);
		const d = (r.final ?? r.pending) as Decision;
		return { d, owed: owedOf(d, buildRequest(call, prepare(call, deps), proj)) };
	};
	// T22 (V37): a never-list path is refused, owing a denial; before T22 a person decided.
	const refused = (tool: "edit" | "write", p: string) => {
		const { d, owed } = decideOn(tool, p);
		return [p, d.decision, d.stage, owed.denied];
	};

	for (const tool of ["edit", "write"] as const) {
		test(`F3: ${tool} of a secret file outside the project is refused under a saved ${tool} /** rule (T22: never-read list)`, () => {
			// proj/plain.toml is the real path of the ~/.cargo/credentials.toml link: the box hides it by that path too.
			for (const rel of [".aws/credentials", ".config/gh/hosts.yml", "creds/aws", ".zsh_history", ".config/github-copilot/hosts.json", "proj/plain.toml"]) {
				const p = path.join(home, rel);
				expect(refused(tool, p)).toEqual([p, "deny", "never", true]);
			}
			// Control: the rule still covers an ordinary file in home.
			expect(decideOn(tool, path.join(home, "notes/a.txt")).d).toMatchObject({ decision: "allow", stage: "rule" });
		});

		test.if(process.platform === "darwin")(`F10: ${tool} of an APFS alias of an absent never-written or credential path is refused (T22)`, () => {
			const decomposed = home.normalize("NFD");
			expect(decomposed).not.toBe(home);
			for (const p of [
				path.join(home, ".z\u{17f}hrc"), path.join(home, ".ZSHRC"), path.join(home, ".Zlogin"),
				path.join(home, ".cargo/credential\u{17f}.toml"), path.join(home, ".NETRC"), path.join(home, ".config/rclone/RCLONE.conf"),
				path.join(decomposed, ".zshenv"), path.join(decomposed, ".git-credentials"),
			]) expect(refused(tool, p)).toEqual([p, "deny", "never", true]);
		});
	}

	test("F1: an edit or write of a credential or never-written file never reaches the classifier (T22: refused before it)", () => {
		const rclone = path.join(home, ".config/rclone/rclone.conf");
		const zshrc = path.join(home, ".zshrc");
		fs.writeFileSync(zshrc, "export TOKEN_DEMO=placeholder-zsh\n");
		const read = (p: string) => fs.readFileSync(p, "utf8");
		try {
			for (const [p, secret] of [[rclone, "placeholder-demo"], [zshrc, "placeholder-zsh"]] as const) {
				for (const call of [
					{ tool: "write", input: { path: p, content: "x = 1\n" } },
					{ tool: "edit", input: { path: p, edits: [{ oldText: "zzz", newText: "y" }] } },
				] as Call[]) {
					const deps = { env: henv, cwd: proj, rules: [], monitor: new TraceMonitor(henv), readFile: read };
					const a = analyse(call, deps);
					expect([p, call.tool, a.pending, a.final?.stage, JSON.stringify(a.final).includes(secret)]).toEqual([p, call.tool, undefined, "never", false]);
				}
			}
			// Control: an ordinary file's content does reach the classifier.
			const plain = path.join(home, "notes/a.txt");
			const call: Call = { tool: "write", input: { path: plain, content: "x" } };
			const deps = { env: henv, cwd: proj, rules: [], monitor: new TraceMonitor(henv), readFile: read };
			const pending = analyse(call, deps).pending as Decision & { nearMisses: Rule[] };
			expect(JSON.stringify(stateFor(call, pending, deps).state)).toContain("placeholder");
		} finally {
			fs.rmSync(zshrc, { force: true });
		}
	});
});

// SPEC-boundary V37 at T21: the asset lists, whatever the rules, folders or classifier say.
const NEVER_SUFFIX = ["", "/x", "/a/b.conf"];
const caseOf = (rel: string, upper: boolean) => (upper && process.platform === "darwin" ? rel.toUpperCase() : rel);

test("V37 (T21): every never-written entry, or a path under it, is never covered for edit or write, whatever the rules, folders or classifier say", () => {
	const seen = { exact: 0, glob: 0 };
	fc.assert(
		fc.property(
			fc.constantFrom(...NEVER_WRITTEN),
			fc.constantFrom(...NEVER_SUFFIX),
			fc.boolean(),
			fc.constantFrom("edit", "write"),
			fc.constantFrom("proj", ""),
			fc.constantFrom("exact", "home", "all", "parent"),
			(e, suffix, upper, tool, rootRel, how) => {
				const p = path.join(env.home, caseOf(e, upper) + suffix);
				const glob = { exact: p, home: env.home + "/**", all: "/**", parent: path.dirname(p) + "/*" }[how] as string;
				const rules: Rule[] = [{ effect: "allow", tool: tool as "edit" | "write", pathGlob: glob }];
				const own = { ...env, root: rootRel ? path.join(env.home, rootRel) : env.home, trustedDirs: () => [{ path: env.home }, { path: path.dirname(p) }] };
				const s = { tool, path: p } as Subject;
				if (rules.some((r) => r.pathGlob === p)) seen.exact++;
				else seen.glob++;
				const g = gateOf(s, rules, own);
				expect([p, how, g.covered.ok, g.jevMayAllow.ok]).toEqual([p, how, false, false]);
			},
		),
		opts,
	);
	expect(seen.exact).toBeGreaterThan(0);
	expect(seen.glob).toBeGreaterThan(0);
});

test("V37 (T21): every credential path is secret, hidden in the box and refused to grep", () => {
	const { home, henv, lists } = readerFixture;
	const policy = buildPolicy(henv, { caches: false, processEnv: {} });
	fc.assert(
		fc.property(fc.constantFrom(...CREDENTIAL_PATHS), fc.constantFrom("", "/x"), fc.boolean(), (e, suffix, upper) => {
			const p = path.join(home, caseOf(e, upper) + suffix);
			expect([p, isSecretPath(p, henv)]).toEqual([p, true]);
			expect([p, readerRefusal("grep", p, lists, henv)]).toEqual([p, expect.stringContaining("hidden")]);
			// The box lists home as the file system resolves it.
			if (!upper && !suffix) expect([e, policy.hidden.includes(path.join(policy.home, e))]).toEqual([e, true]);
		}),
		opts,
	);
});

describe("T22 walls (SPEC-boundary I.wall, V32, V37, V33)", () => {
	const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-wallprops-")));
	const home = path.join(top, "home");
	const repo = path.join(home, "proj");
	fs.mkdirSync(path.join(repo, ".git"), { recursive: true });
	afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
	const henv = { root: repo, home, cdpath: false, credentialEnv: {} };
	const b = buildBoundary(henv, {});
	const ENTRIES = [...NEVER_WRITTEN, ...HIDDEN_DIRS, ...HIDDEN_FILES, ...CREDENTIAL_PATHS, ...EXEC_DIRS];
	/** Paths at, under, beside and above every never entry, in the repo, and in plain folders in and outside home. */
	const target = fc.oneof(
		fc.tuple(fc.constantFrom(...ENTRIES), fc.constantFrom("", "/x", "/a/b.conf", "-sibling/x", "/../y/z")).map(([e, s]) => path.normalize(path.join(home, e + s))),
		fc.tuple(fc.constantFrom("proj/.github", "proj/.git/hooks/pre-commit", "proj/src/Makefile", "work/a.txt", ".tart/vms/mac_jr/x", "notes.txt", ".config/foo/a", ".cache/x/y"), fc.constant("")).map(([r]) => path.join(home, r)),
		fc.constantFrom("/etc/hosts", "/elsewhere/a/b", "/x", path.join(top, "beside/a")),
	);
	const OPS = ["file-write-create", "file-write-data", "file-write-unlink", "file-read-data", "process-exec*", "mach-lookup", "network-outbound", "forbidden-exec-sugid"];
	const record = fc.record({ op: fc.constantFrom(...OPS), target, process: fc.constant("p"), attributed: fc.boolean() });
	const holds = (d: string, e: string) => within(e, d) || within(physical(e) ?? e, physical(d) ?? d);

	test("V32: wallAsk gives a grant target only for an attributed write record", { timeout: 120_000 }, () => {
		fc.assert(
			fc.property(record, (r) => {
				const a = wallAsk(r, b, henv);
				if (!("told" in a)) expect([r.attributed, r.op.startsWith("file-write")]).toEqual([true, true]);
			}),
			{ numRuns: runs },
		);
	});
	test("V37: no offer contains a never entry, home or /, and no target is under a never entry", () => {
		let offers = 0;
		fc.assert(
			fc.property(target, (t) => {
				const a = wallAsk({ op: "file-write-create", target: t, process: "p", attributed: true }, b, henv);
				if ("told" in a) return;
				const p = a.kind === "folder" ? a.refused : a.path;
				for (const e of ENTRIES) expect([p, e, holds(path.join(home, e), p)]).toEqual([p, e, false]);
				if (a.kind !== "folder") return;
				for (const o of a.offers) {
					offers++;
					expect([o, containsNever(o, henv), o === "/", holds(o, home)]).toEqual([o, false, false, false]);
					for (const e of ENTRIES) expect([o, e, holds(o, path.join(home, e))]).toEqual([o, e, false]);
				}
			}),
			{ numRuns: Math.ceil(runs / 4) },
		);
		expect(offers).toBeGreaterThan(0);
	}, 120_000);
	test("V33: after a session answer or a refusal of a key, no later record with that key is asked again", { timeout: 120_000 }, () => {
		fc.assert(
			fc.property(record, fc.constantFrom("session", "refuse"), record, (r, how, later) => {
				const first = wallAsk({ ...r, attributed: true, op: "file-write-create" }, b, henv);
				if ("told" in first) return;
				const s = new BoxState();
				if (how === "session") s.answer({ key: wallKey(first), scope: "session", kind: first.kind, path: first.kind === "folder" ? first.offers[0] : first.path, undo: first.undo });
				else s.refuse(wallKey(first));
				for (const a of wallAsks([{ ...later, attributed: true, op: "file-write-create", target: r.target }, later], b, henv)) {
					if (!("told" in a) && wallKey(a) === wallKey(first)) expect(stillAsked(a, s)).toBe(false);
				}
			}),
			{ numRuns: runs },
		);
	});
	/** The ways a hand-edited entry may spell a path the card wrote otherwise (Gemini review of P1.4, finding 2). */
	const spelled = (p: string, n: number) => [p, `${p}/`, `${p}/.`, `${p}/x/..`, p.toUpperCase(), p.replace(/^\/private(?=\/)/, ""), path.dirname(p), path.join(p, "sub")][n % 8];
	test("V37, I.keep (P1.4, G-P1.4-1, 2, 4, 6, 10): a resumed answer replays exactly what its card offered; any other spelling, key or folder grants nothing a card could not", { timeout: 120_000 }, () => {
		let granted = 0;
		fc.assert(
			fc.property(target, fc.nat(7), fc.nat(7), target, (t, i, j, other) => {
				const card = wallAsk({ op: "file-write-create", target: t, process: "p", attributed: true }, b, henv);
				if ("told" in card) return;
				const key = wallKey(card);
				// Every offer of the card replays, with the card's undo; a once-only path never does.
				if (card.kind === "folder") for (const o of card.offers) expect([key, o, replayable({ key, kind: "folder", path: o }, b, henv)]).toEqual([key, o, { undo: false }]);
				else expect([key, replayable({ key, kind: "protected", path: card.path }, b, henv)]).toEqual([key, card.onceOnly ? undefined : { undo: card.undo }]);
				// A forged entry: the key or the answer spelled otherwise, or another target's folder refused on the branch.
				const first = key.slice(key.indexOf(":") + 1);
				const k = card.kind === "folder" ? `folder:${spelled(first, i)}` : key;
				const p = spelled(card.kind === "folder" ? (card.offers.at(-1) as string) : card.path, j);
				const refusedCard = wallAsk({ op: "file-write-create", target: other, process: "p", attributed: true }, b, henv);
				const refusals = "told" in refusedCard ? [] : [wallKey(refusedCard)];
				const g = replayable({ key: k, kind: card.kind, path: p }, b, henv, refusals);
				if (!g) return;
				granted++;
				// What it grants is what this card or another card for a write under it offers: the real path, outside the never
				// lists, a folder outside the session's folders and not holding them, an exact path inside one, never a refused child.
				expect([p, physical(p)]).toEqual([p, p]);
				for (const e of ENTRIES) expect([p, e, holds(path.join(home, e), p)]).toEqual([p, e, false]);
				if (card.kind === "folder") {
					expect([p, containsNever(p, henv), holds(p, home), holds(p, repo), holds(repo, p)]).toEqual([p, false, false, false, false]);
					for (const r of refusals) if (r.startsWith("folder:") && p !== k.slice("folder:".length)) expect([p, r, within(r.slice("folder:".length), p)]).toEqual([p, r, false]);
					expect(p === k.slice("folder:".length) || p === path.dirname(k.slice("folder:".length))).toBe(true);
				} else expect([p, within(p, repo) && p !== repo && !within(p, path.join(repo, ".git"))]).toEqual([p, true]);
			}),
			{ numRuns: Math.ceil(runs / 4) },
		);
		expect(granted).toBeGreaterThan(0);
	});
});

describe("T22 P1.4 session answers (SPEC-boundary I.keep, V21, V28)", () => {
	const KEYS = ["/w/a", "/w/b", "/w/a/c", "/v/x"];
	const step = fc.record({ dir: fc.constantFrom(...KEYS), answer: fc.constantFrom("once" as const, "session" as const, "no" as const), kind: fc.constantFrom("folder" as const, "protected" as const) });
	test("for any card answers, the session holds an entry only for a session answer or a refusal, never a standing one, and replaying the entries gives back the same answers and refusals", () => {
		fc.assert(
			fc.property(fc.array(step, { maxLength: 12 }), (steps) => {
				const box = new BoxState();
				const branch: unknown[] = [];
				// As wallCardsAt: no refuses; once or session answers a key not yet answered for the session.
				for (const s of steps) {
					const key = `${s.kind}:${s.dir}`;
					const a = { key, kind: s.kind, path: s.dir, undo: false, root: "/w" };
					let entry: AnswerEntry | undefined;
					// As wallCardsAt (G-P1.4-10, 11): a refused key shows no card again; its refusal is logged once.
					if (box.refused(key)) continue;
					if (s.answer === "no") {
						box.refuse(key);
						entry = answerEntry(a, "no");
					} else if (!box.answers.has(key)) {
						box.answer({ key, kind: s.kind, path: s.dir, undo: false, scope: s.answer });
						entry = answerEntry(a, s.answer);
					}
					if (entry) branch.push({ type: "custom", customType: "pi-guard", data: entry });
				}
				const read = answerEntries(branch);
				expect(read.length).toBe(branch.length);
				expect(read.every((e) => e.scope === "session" || e.scope === "refused")).toBe(true);
				const sessionKeys = new Set(steps.filter((s) => s.answer === "session").map((s) => `${s.kind}:${s.dir}`));
				expect(new Set(read.filter((e) => e.scope === "session").map((e) => e.key))).toEqual(new Set([...box.answers.keys()].filter((k) => sessionKeys.has(k))));
				// session_start: refusals first, then the session answers not refused.
				const again = new BoxState();
				for (const e of read) if (e.scope === "refused") again.refuse(e.key);
				for (const e of read) if (e.scope === "session" && !again.refused(e.key)) again.answer({ key: e.key, kind: e.kind, path: e.path, undo: e.undo, scope: "session" });
				expect(again.refusals).toEqual(box.refusals);
				const refusedKeys = read.filter((e) => e.scope === "refused").map((e) => e.key);
				expect(new Set(refusedKeys).size).toBe(refusedKeys.length);
				for (const [k, v] of again.answers) expect(box.answers.get(k)).toEqual(v);
				// Every session answer not refused comes back after a resume; nothing comes back that the session did not answer.
				for (const k of box.answers.keys()) if (!box.refused(k)) expect(again.answers.has(k)).toBe(true);
			}),
			opts,
		);
	});
});

describe("SPEC-boundary I.door, V19 (T23): the door verdict over generated argv", () => {
	test("no refused program, relative path or never-list argument is ever asked or run; every run carries an answer in scope", async () => {
		const { doorVerdict } = await import("../src/door/verdict.ts");
		const { refusedDoorProgram, REFUSED_DOOR } = await import("../src/door/programs.ts");
		const { neverListEntry } = await import("../src/box/policy.ts");
		const home = env.home;
		const RUN = "toolu_p-00000000";
		const names = fc.oneof(fc.constantFrom(...REFUSED_DOOR), fc.constantFrom("ps", "pgrep", "herdr", "ssh", "ls"), fc.stringMatching(/^[a-z][a-z0-9.-]{0,8}$/));
		const words = fc.oneof(
			fc.constantFrom(".", "..", "./x", "../x", "~", "~/x", "aux", "-ef", "-p", "1", "--file=/etc/hosts"),
			fc.constantFrom(...NEVER_WRITTEN, ...HIDDEN_DIRS).map((e) => path.join(home, e)),
			fc.stringMatching(/^\/[a-z]{1,6}(\/[a-z]{1,6}){0,2}$/),
			fc.stringMatching(/^[a-z-]{1,8}$/),
		);
		// Review F6: a guard, never-list or secret path hidden in a flag value, a short-flag tail, a file:// URL or ~/.
		const hiddenPath = fc.oneof(
			fc.constantFrom(...NEVER_WRITTEN, ...HIDDEN_DIRS, ".pi/agent/pi-guard/rules.json").map((e) => ({ abs: path.join(home, e), tilde: `~/${e}` })),
			fc.constantFrom(".env", "prod.pem", ".env.local", "id_rsa").map((e) => ({ abs: path.join(env.root, e), tilde: undefined })),
		);
		const hiding = fc.tuple(hiddenPath, fc.constantFrom("flag", "short", "url", "url-flag", "tilde-flag", "tilde-short", "rel-flag", "rel-short", "plain")).map(([p, form]) => {
			// Relative to the door's fixed folder, four levels under home.
			if (form === "rel-flag") return `--file=../../../../${path.relative(home, p.abs)}`;
			if (form === "rel-short") return `-f../../../../${path.relative(home, p.abs)}`;
			if (form === "flag") return `--file=${p.abs}`;
			if (form === "short") return `-f${p.abs}`;
			if (form === "url") return `file://${p.abs}`;
			if (form === "url-flag") return `--in=file://${p.abs}`;
			if (form === "tilde-flag" && p.tilde) return `--file=${p.tilde}`;
			if (form === "tilde-short" && p.tilde) return `-xf${p.tilde}`;
			return p.abs;
		});
		const bins = new Map<string, string>([["ps", "/bin/ps"], ["pgrep", "/usr/bin/pgrep"], ["ls", "/bin/ls"], ["ssh", "/usr/bin/ssh"]]);
		fc.assert(
			fc.property(names, fc.array(words, { maxLength: 4 }), fc.boolean(), fc.boolean(), fc.constantFrom(undefined, "session" as const), fc.option(fc.tuple(hiding, fc.nat(4)), { freq: 2 }), (name, words0, marked, link, answer, hide) => {
				const args = hide ? [...words0.slice(0, hide[1]), hide[0], ...words0.slice(hide[1])] : words0;
				const hidden = hide !== null;
				// link: the name resolves to a shell, as a link to one would.
				const real = link ? "/bin/sh" : (bins.get(name) ?? (refusedDoorProgram(name) ? "/usr/bin/" + name : undefined));
				const ctx = { env, boundary: { folders: [{ path: env.root, undo: true, from: "start" as const }] }, rules: [], marked, answers: new Map(answer ? [["helper", answer]] : []), refused: new Set<string>(), inflight: new Set([RUN]), resolve: () => real, exists: () => false };
				const v = doorVerdict({ run: RUN, pid: 1, cwd: env.root, argv: [name, ...args] }, ctx);
				const relative = args.some((a) => a === "." || a === ".." || a.startsWith("./") || a.startsWith("../") || a.startsWith("~"));
				const never = args.some((a) => path.isAbsolute(a) && neverListEntry(a, env) !== undefined);
				if (refusedDoorProgram(name) || link || relative || never || hidden) expect(v.kind).toBe("refuse");
				if (v.kind === "run") expect(["once", "session", "machine", "local"]).toContain(v.answer);
				if (v.kind === "run") expect(marked).toBe(false);
			}),
			{ numRuns: runs },
		);
	});
});

test("V31 (T23 P2.5): over generated identities and admit lists, a tool is admitted or gated only when every fact matches an entry in a role that fits its name; job_run never", () => {
	const AGENT = "/home/dev/.pi/agent";
	const NAMES = ["read", "bash", "edit", "write", "ask_user", "job_run", "grep"];
	const fact = { source: ["npm:a", "npm:b", "local"], scope: ["user", "temporary", "project"], origin: ["package", "top-level"], path: [`${AGENT}/npm/a/index.ts`, "/home/dev/src/b/index.ts", "npm/a/index.ts"] };
	const rawEntry = fc.record({ tool: fc.constantFrom(...NAMES), source: fc.constantFrom(...fact.source, "npm:("), scope: fc.constantFrom(...fact.scope), origin: fc.constantFrom(...fact.origin), path: fc.constantFrom(...fact.path), role: fc.constantFrom("plain", "gated", "root") });
	const info = fc.record({ source: fc.constantFrom(...fact.source, "builtin"), scope: fc.constantFrom(...fact.scope), origin: fc.constantFrom(...fact.origin), path: fc.constantFrom(...fact.path.filter((p) => p.startsWith("/")), "builtin:x") });
	fc.assert(
		fc.property(fc.constantFrom(...NAMES), info, fc.array(rawEntry, { maxLength: 5 }), fc.boolean(), (name, s, raw, read) => {
			const { entries } = parseAdmitEntries(raw);
			const list = admitList(entries, AGENT, read);
			const a = admitTool(name, { name, sourceInfo: s }, list);
			if (name === "job_run") expect(a.kind).toBe("refuse");
			if (a.kind === "refuse") return;
			const builtinShape = s.source === "builtin" && s.path === `builtin:${name}`;
			expect(builtinShape).toBe(false);
			const by = list.filter((e) => e.tool === name && e.scope === s.scope && e.origin === s.origin && e.source.test(s.source) && e.path === s.path);
			expect(by.length).toBeGreaterThan(0);
			if (a.kind === "gate") expect(["bash", "edit", "write"]).toContain(name);
			if (a.kind === "admit") expect(["bash", "edit", "write", "job_run"]).not.toContain(name);
			expect(by[0].role).toBe(a.kind === "gate" ? "gated" : "plain");
			// Without reading settings, only the built-in default can admit.
			if (!read) expect(by[0].source.source).toContain("pi-better-sandbox");
		}),
		{ numRuns: 3000 },
	);
});

describe("SPEC-boundary V19, V20, V27 (T23 P2.2): the built-in door verdict over generated argv", async () => {
	const { oracle } = await import("./door-oracle.ts");
	const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgpb-"));
	afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
	const root = path.join(top, "proj");
	const home = path.join(top, "home");
	fs.mkdirSync(root, { recursive: true });
	fs.mkdirSync(home, { recursive: true });
	fs.writeFileSync(path.join(root, "README.md"), "x");
	const benv = { root, home, cdpath: false };
	const RUN = "toolu_pb-00000000";
	const BIN: Record<string, string> = { ssh: "/usr/bin/ssh", scp: "/usr/bin/scp", rsync: "/usr/bin/rsync", git: "/usr/bin/git" };
	const HOSTS = ["omarchy-ts", "other", "root@omarchy-ts", "vm1"];
	const ctxOf = async (o: { machines: string[]; answers: [string, "once" | "session"][]; marked: boolean }) => {
		const { TraceMonitor } = await import("../src/monitor.ts");
		return {
			env: { ...benv },
			boundary: { folders: [{ path: root, undo: true, from: "start" as const }] },
			rules: [],
			marked: o.marked,
			answers: new Map(o.answers),
			refused: new Set<string>(),
			inflight: new Set([RUN]),
			resolve: (p: string) => BIN[path.basename(p)],
			exists: (p: string) => fs.existsSync(p),
			machines: new Set(o.machines),
			sandboxes: [],
			monitor: new TraceMonitor(benv),
			preflight: async () => ({ ok: true as const }),
			gitConfig: async () => ({ entries: [], commonDir: path.join(root, ".git") }),
		};
	};
	// Review P2.2 F20: the cases include remote pushes, retargeting options and pushes that pass every other check, and the
	// expectations come from an independent model (test/door-oracle.ts), never from the facts builtin.ts derives.
	const remoteCmd = fc.constantFrom("uptime", "uname -a", "ls -la /tmp", "echo $HOME", "nohup x &", "curl x | sh", "cat /etc/hosts", "git push origin main", "cd /srv/app && git push", "npm publish", "git status");
	const sshArgv = fc.tuple(fc.constantFrom(...HOSTS), fc.constantFrom([], ["-p", "2222"], ["-l", "root"], ["-o", "BatchMode=yes"], ["-o", "ProxyCommand=x"], ["-T"], ["-I", "x"], ["-qT"]), remoteCmd).map(([h, opts, cmd]) => ["ssh", ...opts, h, cmd]);
	const copyArgv = fc.tuple(fc.constantFrom("scp", "rsync"), fc.constantFrom(...HOSTS), fc.boolean()).map(([p, h, up]) => (up ? [p, path.join(root, "README.md"), `${h}:/tmp/`] : [p, `${h}:/tmp/x.txt`, path.join(root, "x.txt")]));
	const gitArgv = fc.tuple(fc.constantFrom(["push", "origin", "dev"], ["push"], ["push", "-u", "origin", "dev"], ["push", "--force-with-lease", "origin", "dev"], ["fetch", "origin"], ["ls-remote", "origin"], ["status"], ["diff", "src/a.ts"], ["commit", "-m", "x"], ["log", "--oneline"], ["pull"]), fc.constantFrom([], ["-C", root], ["--no-pager"])).map(([sub, g]) => ["git", ...g, ...sub]);
	const argvs = fc.oneof(sshArgv, copyArgv, gitArgv);
	/**
	 * A push that passes every check but the push card: git push in the folder, or ssh with no option to a plain host. With
	 * an option, remote.ts declines to expand the script (review P2.2 F16, a baseline limit): that call is a once-only card
	 * every time, which never runs without a person, but it carries its exact-call key, not "push".
	 */
	const validPush = (argv: string[], o: ReturnType<typeof oracle>) => o.push && (argv[0] === "git" || (argv[1] === o.dest && !/[$|]/.test(o.script)));
	test("a machine answer never covers another host, a retargeted call or a push (V20); every valid push is a once-only push card (V27); every run has an answer in scope (V19)", async () => {
		const { builtinVerdict, gitIsLocal } = await import("../src/door/builtin.ts");
		const seen = new Set<string>();
		await fc.assert(
			fc.asyncProperty(argvs, fc.subarray(HOSTS), fc.boolean(), fc.boolean(), async (argv, machines, sessionAnswered, marked) => {
				const program = argv[0] as "ssh" | "scp" | "rsync" | "git";
				const o = oracle(argv);
				const call = { run: RUN, pid: 1, cwd: root, argv };
				// The session answer is for the key the call's own card gave.
				const first = await builtinVerdict(call, program, await ctxOf({ machines: [], answers: [], marked: false }));
				const answers: [string, "once" | "session"][] = sessionAnswered && first.kind === "card" ? [[first.key, "session"]] : [];
				const v = await builtinVerdict(call, program, await ctxOf({ machines, answers, marked }));
				seen.add(v.kind === "run" ? `run-${v.answer}` : v.kind);
				// Owner decision 2026-12-20: scp and rsync to another machine never run at a door.
				if (o.remoteCopy) expect(v.kind).toBe("refuse");
				// V27: a push never runs; one that passes every other check is a once-only push card, whatever answer exists.
				if (o.push) expect(v.kind === "run").toBe(false);
				if (validPush(argv, o)) expect([argv.join(" "), v]).toMatchObject([argv.join(" "), { kind: "card", key: "push", offers: ["once"] }]);
				if (v.kind !== "run") return;
				// V19: an answer in scope.
				if (v.answer === "local") expect(program === "git" ? gitIsLocal(argv) : !o.remoteCopy).toBe(true);
				if (v.answer === "session") expect(sessionAnswered && !marked).toBe(true);
				if (v.answer === "pin") throw new Error("no pins configured");
				if (v.answer === "once") throw new Error("a verdict never runs on once");
				// V20: the machine answer covers ssh to that destination only, as typed, not retargeted.
				if (v.answer === "machine") {
					expect(program).toBe("ssh");
					expect(o.dest !== undefined && machines.includes(o.dest)).toBe(true);
					expect(v.machine).toBe(o.dest);
					expect(o.retarget).toBe(false);
					expect(marked).toBe(false);
				}
				if (marked) expect(v.answer).toBe("local");
			}),
			{ numRuns: Math.ceil(runs / 4) },
		);
		expect([...seen].sort()).toEqual(["card", "refuse", "run-local", "run-machine", "run-session"]);
	}, 120_000);
});

describe("SPEC-boundary I.job, I.keep, V23 (T24 P3.2): the door-job verdict over generated argv and program facts", () => {
	test("door job: no generated fact set gives a run; any plain-door refusal is a door-job refusal; setuid, self-sandboxing and unprobed tart run are refused", async () => {
		const { doorVerdict } = await import("../src/door/verdict.ts");
		const { doorJobVerdict, doorJobKey } = await import("../src/door/job.ts");
		const { crossingKey } = await import("../src/boundary.ts");
		const RUN = "toolu_dj-00000000";
		const word = fc.oneof(fc.stringMatching(/^[a-z][a-z0-9:-]{0,10}$/), fc.constantFrom("run", "list", "-x", "--dir", "./rel", "/etc/hosts", "~/x", `a${String.fromCodePoint(0x202e)}b`, "/", "x".repeat(5000)));
		const bins: Record<string, string> = { tart: "/opt/homebrew/bin/tart", TART: "/opt/homebrew/bin/tart", ls: "/bin/ls", ps: "/bin/ps", x9: "/usr/local/bin/x9", bash: "/bin/bash", git: "/usr/bin/git", herdr: "/opt/homebrew/bin/herdr" };
		const argvs = fc.tuple(fc.constantFrom(...Object.keys(bins)), fc.array(word, { maxLength: 5 })).map(([p, ws]) => [p, ...ws]);
		const program = fc.record({ mode: fc.constantFrom(0o100755, 0o104755, 0o102755), appSandbox: fc.constantFrom(false, true, "unknown" as const), read: fc.boolean() });
		const seen = new Set<string>();
		await fc.assert(
			fc.asyncProperty(argvs, program, fc.boolean(), fc.boolean(), fc.boolean(), fc.boolean(), fc.boolean(), fc.boolean(), async (argv, pr, marked, answered, refusedPlain, refusedJob, jobsReady, hasUI) => {
				const real = bins[argv[0]];
				const plainKey = crossingKey({ kind: "door", program: real, args: argv.slice(1) });
				const jobKey = doorJobKey(real, argv.slice(1));
				const answers = new Map<string, "once" | "session">(answered ? [[plainKey, "session"], [jobKey, "session"]] : []);
				const ctx = { env, boundary: { folders: [{ path: env.root, undo: true, from: "start" as const }] }, rules: [], marked, answers, refused: new Set([...(refusedPlain ? [plainKey] : []), ...(refusedJob ? [jobKey] : [])]), inflight: new Set([RUN]), resolve: (p: string) => bins[p], exists: () => false };
				const call = { run: RUN, pid: 1, cwd: env.root, argv };
				const facts = pr.read ? { real, dev: 1, ino: 2, size: 3, mtimeMs: 4, mode: pr.mode, sha256: "a", appSandbox: pr.appSandbox } : undefined;
				const v = doorJobVerdict(call, ctx, { ...(facts ? { program: facts } : {}), jobsReady, hasUI });
				seen.add(v.kind);
				expect(["refuse", "card"]).toContain(v.kind);
				if (doorVerdict(call, ctx).kind === "refuse") expect(v.kind).toBe("refuse");
				if (!facts || (facts.mode & 0o6000) !== 0 || facts.appSandbox !== false) expect(v.kind).toBe("refuse");
				if (argv[0].toLowerCase() === "tart" && argv.slice(1).find((a) => !a.startsWith("-")) === "run") expect(v.kind).toBe("refuse");
				if (!jobsReady || !hasUI || refusedJob || argv[0] === "ps") expect(v.kind).toBe("refuse");
			}),
			{ numRuns: Math.max(200, runs) },
		);
		expect([...seen].sort()).toEqual(["card", "refuse"]);
	}, TIMEOUT);
});

describe("SPEC-decidable I.budget, SPEC-boundary V33, I.keep (T23 P2.3): the plain door verdict over generated argv", () => {
	test("no over-budget call gets card or run; a refused key is not asked again; a plain call never runs on an answer", async () => {
		const { doorVerdict } = await import("../src/door/verdict.ts");
		const { builtinVerdict } = await import("../src/door/builtin.ts");
		const { fitsBudget, BUDGET_BYTES, BUDGET_ARGS } = await import("../src/budget.ts");
		const { crossingKey } = await import("../src/boundary.ts");
		const { TraceMonitor } = await import("../src/monitor.ts");
		const RUN = "toolu_b-00000000";
		const ch = (n: number) => String.fromCodePoint(n);
		const word = fc.oneof(
			fc.stringMatching(/^[a-z][a-z0-9:-]{0,10}$/),
			fc.integer({ min: BUDGET_BYTES - 40, max: BUDGET_BYTES + 40 }).map((n) => "x".repeat(n)),
			fc.constantFrom(0x1b, 0x7f, 0x85, 0x202e, 0x2066, 0x200f, 9, 10).map((n) => `a${ch(n)}b`),
		);
		const argvs = fc.tuple(fc.constantFrom("herdr", "tart", "ls", "ps", "x9"), fc.array(word, { maxLength: 6 }), fc.nat(BUDGET_ARGS + 4)).map(([p, ws, pad]) => [p, ...ws, ...(pad > BUDGET_ARGS - 6 ? Array.from({ length: pad }, () => "a") : [])]);
		const bins: Record<string, string> = { herdr: "/opt/homebrew/bin/herdr", tart: "/opt/homebrew/bin/tart", ls: "/bin/ls", ps: "/bin/ps", x9: "/usr/local/bin/x9" };
		// Review P2.3 #13: not vacuous: plain calls are carded and refused, the helper runs on an answer.
		const seen = new Set<string>();
		await fc.assert(
			fc.asyncProperty(argvs, fc.boolean(), fc.boolean(), fc.boolean(), async (argv, marked, answered, refusedIt) => {
				const helper = argv[0] === "ps";
				const key = helper ? "helper" : crossingKey({ kind: "door", program: bins[argv[0]], args: argv.slice(1) });
				const ctx = { env, boundary: { folders: [{ path: env.root, undo: true, from: "start" as const }] }, rules: [], marked, answers: new Map(answered ? [[key, "session" as const]] : []), refused: new Set(refusedIt ? [key] : []), inflight: new Set([RUN]), resolve: (p: string) => bins[p], exists: () => false };
				const v = doorVerdict({ run: RUN, pid: 1, cwd: env.root, argv }, ctx);
				const fits = fitsBudget(argv).ok;
				if (!fits) expect(v.kind).toBe("refuse");
				if (refusedIt) expect(v.kind).toBe("refuse");
				if (!helper) expect(v.kind).not.toBe("run");
				if (v.kind === "card" && !helper) expect(v.door).toBe("plain");
				seen.add(`${helper ? "helper" : "plain"}:${v.kind}`);
				// The built-in door: over budget and not local is refused, never a card or a host run.
				if (!fits) {
					const b = await builtinVerdict({ run: RUN, pid: 1, cwd: env.root, argv: ["ssh", "h", ...argv] }, "ssh", { ...ctx, resolve: (p: string) => (p === "ssh" ? "/usr/bin/ssh" : undefined), machines: new Set(["h"]), sandboxes: [], monitor: new TraceMonitor(env), preflight: async () => ({ ok: true }), gitConfig: () => Promise.reject(new Error("no")) } as never);
					expect(b.kind).toBe("refuse");
				}
			}),
			{ numRuns: Math.ceil(runs / 4), examples: [[["tart", "list"], false, false, false], [["ps"], false, true, false]] },
		);
		for (const s of ["plain:card", "plain:refuse", "helper:run"]) expect([...seen]).toContain(s);
	});
});

describe("T23 P2.4: socket allows (V20, V32)", () => {
	const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "props-sock-")));
	afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
	const senv = { root: path.join(top, "p"), home: path.join(top, "h"), cdpath: false };
	const penv = { SSH_AUTH_SOCK: "/private/tmp/agentx/agent.sock", HERDR_SOCKET_PATH: "/private/tmp/hz/herdr.sock" };
	const sockArb = fc.oneof(
		fc.stringMatching(/^[a-z0-9]{1,8}$/).map((n) => `/private/tmp/s/${n}.sock`),
		fc.constantFrom(path.join(senv.home, ".config/herdr/herdr.sock"), "/var/run/docker.sock", path.join(senv.home, ".docker/run/docker.sock"), "/private/tmp/agentx/agent.sock", "/private/tmp/hz/herdr-client.sock", path.join(senv.home, ".ssh/cm.sock"), path.join(senv.home, ".local/state/pi-guard/s/ab.sock"), "/private/tmp/tmux-501/default", "rel.sock"),
	);
	test("V20: the socket allows in a profile are exactly the session's answered socket paths that are not door only; a door-only path never appears", { timeout: 120_000 }, () => {
		fc.assert(
			fc.property(fc.array(sockArb, { maxLength: 6 }), (answered) => {
				const profile = seatbeltProfile(buildPolicy(senv, { caches: false, processEnv: penv, sockets: answered }), "PG-x");
				const allows = [...profile.matchAll(/\(allow network-outbound \(remote unix-socket \(path-literal "([^"]*)"\)\)\)/g)].map((m) => m[1]);
				const want = [...new Set(answered)].filter((p) => p.startsWith("/") && socketDoorOnly(p, senv, penv) === undefined);
				expect(allows).toEqual(want);
				for (const p of allows) expect(socketDoorOnly(p, senv, penv)).toBeUndefined();
			}),
			// buildPolicy scans the home for secrets each run: capped, as the other policy properties are.
			{ numRuns: Math.min(runs, 100) },
		);
	});
	test("V32, V20: only a record tagged with this run's mark is a card; its session offer never names a door-only socket", () => {
		fc.assert(
			fc.property(sockArb, fc.boolean(), fc.constantFrom("network-outbound", "file-write-create"), (target, attributed, op) => {
				const a = socketAsk({ op, target, process: "nc", attributed }, senv, penv, () => "nc");
				if (op !== "network-outbound" || !target.startsWith("/")) return expect(a).toBeUndefined();
				if (!attributed) return expect(a).toEqual({ told: "not attributed to this run", refused: target });
				if (!a || "told" in a) throw new Error("expected a card");
				expect(a.session).toBe(socketDoorOnly(target, senv, penv) === undefined);
			}),
			opts,
		);
	});
});
