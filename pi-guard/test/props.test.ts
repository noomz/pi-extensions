/**
 * Property tests: random commands against an oracle of real effects written
 * from the man pages, kept apart from the guard's own effect table.
 * PROPS_RUNS sets the run count (default 2000; CI uses 10000).
 */
import { describe, expect, test } from "bun:test";
import path from "node:path";
import fc from "fast-check";
import { boxable } from "../src/box/boxable.ts";
import { analyse, type Decision, owedOf, prepare } from "../src/decide.ts";
import { buildRequest } from "../src/request.ts";
import { commandGroups } from "../src/parse.ts";
import { checkS3, hardDenyBash } from "../src/harddeny.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { planOffers } from "../src/offers.ts";
import { parseCommand, type SimpleCommand } from "../src/parse.ts";
import { risky } from "../src/provenance.ts";
import { bashSubjects } from "../src/remote.ts";
import { contains, matches, type Rule, type Subject } from "../src/rules.ts";
import { command, env, rulesFor, runs, simple, trust, WHATS } from "./gen.ts";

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
});

describe("decidable requests (SPEC-decidable V18, V19)", () => {
	const bash = (cmd: string) => ({ tool: "bash", input: { command: cmd } });
	const verdictOf = (cmd: string, rules: Rule[] = [], taint = false) => {
		const monitor = new TraceMonitor(env);
		if (taint) monitor.observe({ tool: "read", path: `${env.home}/.ssh/id_ed25519` });
		const deps = { env, cwd: env.root, rules, monitor };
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
