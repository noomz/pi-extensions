/**
 * Z3 as an independent oracle for the hand-written contains() and overlaps().
 * The encoding of matches() is in test/z3/encode.ts; src/rules-z3.md explains it.
 * Every SAT model is replayed as a concrete call through the TS matches(), so a
 * reported mismatch says whether a real command reproduces it.
 */
import fs from "node:fs";
import path from "node:path";
import { afterAll, beforeAll, expect, test } from "bun:test";
import fc from "fast-check";
import { init, killThreads } from "z3-solver";
import { boxable, outsideReason } from "../src/box/boxable.ts";
import { bashRoute } from "../src/route.ts";
import { EXEC_DIRS, HIDDEN_DIRS, HIDDEN_FILES, NEVER_WRITTEN } from "../src/box/policy.ts";
import { BoxState } from "../src/box/state.ts";
import { askFromFacts, stillAsked, wallAsk, wallKey } from "../src/box/walls.ts";
import { buildBoundary } from "../src/boundary.ts";
import { gateOf } from "../src/gate.ts";
import { analyse, type Call, type Decision, owedOf, prepare } from "../src/decide.ts";
import { CREDENTIAL_PATHS, type Env, flagsOf } from "../src/effects.ts";
import { allowCovers, legacyUnseen } from "../src/grants.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { commitKeeps, type Keep } from "../src/keep.ts";
import { buildRequest } from "../src/request.ts";
import { DYN, parseCommand } from "../src/parse.ts";
import { bashSubjects } from "../src/remote.ts";
import { contains, matches, overlaps, type Rule, type Subject } from "../src/rules.ts";
import { command, env, pair, ROOT_GLOBS, rooted, rootedSubjects, rule, rulesFor, runs, subjects } from "./gen.ts";
import { BUDGET_ARGS, BUDGET_BYTES } from "../src/budget.ts";
import { socketAllowFromFacts, socketFromFacts } from "../src/box/sockets.ts";
import { BUILTIN_SMT, BUILTIN_VARS, budgetSmt, SOCKET_SMT, SOCKET_VARS, DOOR_JOB_SMT, DOOR_JOB_VARS, DOOR_SMT, DOOR_VARS, Encoding, features, flagUniverse, lit, ROUTE_SMT, ROUTES, STILL_SMT, WALL_SMT, WALL_VARS, wallOfferSmt } from "./z3/encode.ts";
import { doorFromFacts } from "../src/door/verdict.ts";
import { builtinFromFacts } from "../src/door/builtin.ts";

const TIMEOUT = 600_000;
type Z3 = Awaited<ReturnType<typeof init>>["Z3"];
let Z: Z3;
let ctx: ReturnType<Z3["mk_context"]>;
let em: Awaited<ReturnType<typeof init>>["em"];

beforeAll(async () => {
	const api = await init();
	em = api.em;
	Z = api.Z3;
	ctx = Z.mk_context(Z.mk_config());
});
afterAll(() => killThreads(em));

async function run(smt: string): Promise<string> {
	return (await Z.eval_smtlib2_string(ctx, smt)).trim();
}

/** After thousands of queries one context starts answering unknown to easy ones; a fresh context does not. */
function freshContext() {
	Z.del_context(ctx);
	ctx = Z.mk_context(Z.mk_config());
}

type Model = Record<string, string | number | boolean>;

function decode(v: string): string | number | boolean {
	if (v === "true" || v === "false") return v === "true";
	if (v.startsWith('"')) return v.slice(1, -1).replace(/""/g, '"').replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, h) => String.fromCodePoint(parseInt(h, 16)));
	const neg = v.match(/^\(- (\d+)\)$/);
	return neg ? -Number(neg[1]) : Number(v);
}

/** sat/unsat for the conjunction; on sat, the model. Anything else fails the test. */
async function solve(enc: Encoding, asserts: string[]): Promise<Model | null> {
	const query = "(reset)(set-option :timeout 20000)" + enc.declarations() + asserts.map((a) => "(assert " + a + ")").join("") + "(check-sat)";
	let res = await run(query);
	if (res !== "sat" && res !== "unsat") {
		freshContext();
		res = await run(query);
	}
	if (res === "unsat") return null;
	if (res !== "sat") throw new Error("z3 said " + res + " for:\n" + asserts.join("\n"));
	const out = await run("(get-value (" + enc.vars().join(" ") + "))");
	const m: Model = {};
	for (const [, k, v] of out.matchAll(/\(([A-Za-z]\w*) ("(?:[^"]|"")*"|true|false|\(- \d+\)|\d+)\)/g)) m[k] = decode(v);
	const missing = enc.vars().filter((v) => !(v in m));
	if (missing.length) throw new Error("z3 model lacks " + missing.join(" ") + ":\n" + out);
	return m;
}

/** A call that matches b but not a, or null when b ⊆ a. */
async function bNotA(enc: Encoding, a: Rule, b: Rule): Promise<Model | null> {
	const mb = enc.matches(b);
	const domain = enc.flagDomain();
	for (const alt of enc.negation(a)) {
		const m = await solve(enc, [domain, mb, alt]);
		if (m) return m;
	}
	return null;
}

/** An encoding sized for these rules; surveys (no pinned call) restrict flags to their finite universe. */
function boundsFor(rules: Rule[], pinned?: { pos: number; flags: number; touched: number }) {
	const argv = Math.max(0, ...rules.map((r) => r.argv?.length ?? 0));
	const b = { pos: Math.max(argv + 2, pinned?.pos ?? 0), flags: Math.max(3, pinned?.flags ?? 0), touched: Math.max(1, pinned?.touched ?? 0) };
	return new Encoding(b, pinned ? undefined : flagUniverse(rules));
}

const shq = (w: string) => (w === DYN ? "$UNSET_X" : "'" + w.replace(/'/g, "'\\''") + "'");

/** Concrete calls built from a model: bash words in both orders, or the edited path. */
function replay(m: Model): Subject[] {
	if (m.tool === 1 || m.tool === 2) return [{ tool: m.tool === 1 ? "edit" : "write", path: String(m.path) }];
	const pos = Array.from({ length: Number(m.plen) }, (_, i) => String(m["p" + i]));
	const flags = Array.from({ length: Number(m.flen) }, (_, i) => String(m["f" + i]));
	const out: Subject[] = [];
	for (const words of [
		[...pos, ...flags],
		[...flags, ...pos],
	]) {
		const inner = (m.cwdNull ? "" : "cd " + shq(String(m.cwd)) + " && ") + [String(m.program), ...words].map(shq).join(" ");
		const cmd = m.hasHost ? "ssh " + String(m.host) + " " + shq(inner) : inner;
		const s = bashSubjects(parseCommand(cmd, env.root, env)).subjects.at(-1);
		if (s) out.push(s);
	}
	return out;
}

/** The calls replay() parses, as calls the whole pipeline can decide. */
function replayCalls(m: Model): Call[] {
	if (m.tool === 1 || m.tool === 2) return [{ tool: m.tool === 1 ? "edit" : "write", input: { path: String(m.path) } }];
	const pos = Array.from({ length: Number(m.plen) }, (_, i) => String(m["p" + i]));
	const flags = Array.from({ length: Number(m.flen) }, (_, i) => String(m["f" + i]));
	return [[...pos, ...flags], [...flags, ...pos]].map((words) => {
		const inner = (m.cwdNull ? "" : "cd " + shq(String(m.cwd)) + " && ") + [String(m.program), ...words].map(shq).join(" ");
		return { tool: "bash", input: { command: m.hasHost ? "ssh " + String(m.host) + " " + shq(inner) : inner } };
	});
}

// ---------------------------------------------------------------------------
// Generators
// ---------------------------------------------------------------------------

/** An allow rule against a deny or ask rule, the pairs conflicts() checks. */
const clash = fc.tuple(rule, rule, fc.constantFrom("deny", "ask")).map(([a, b, e]) => [{ ...a, effect: "allow" }, { ...b, effect: e }] as [Rule, Rule]);

// ---------------------------------------------------------------------------
// Survey helpers: collect every mismatch, report the shortest few
// ---------------------------------------------------------------------------

interface Mismatch {
	kind: string;
	a: Rule;
	b: Rule;
	confirmed: string | null;
	model: Model;
}

function report(found: Mismatch[]): string {
	const seen = new Set<string>();
	const lines: string[] = [];
	for (const m of [...found].sort((x, y) => JSON.stringify([x.a, x.b]).length - JSON.stringify([y.a, y.b]).length)) {
		const key = m.kind + JSON.stringify([m.a, m.b]);
		if (seen.has(key) || lines.length >= 12) continue;
		seen.add(key);
		lines.push(m.kind + (m.confirmed ? " CONFIRMED by " + m.confirmed : " model-only") + "\n  a=" + JSON.stringify(m.a) + "\n  b=" + JSON.stringify(m.b) + "\n  model=" + JSON.stringify(m.model));
	}
	return found.length + " mismatches\n" + lines.join("\n");
}

const describeSubject = (s: Subject) => (s.tool === "bash" ? (s.host ? "[" + s.host + "] " : "") + [s.cmd.program, ...s.cmd.args].join(" ") + " (cwd " + s.cmd.cwd + ")" : s.tool + " " + s.path);

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test("lit() round-trips quotes, backslashes and DYN through Z3", async () => {
	for (const s of ['say "hi"', "a\\u{41}b", DYN, "-rf", "/p/src/**"]) {
		const enc = new Encoding({ pos: 0, flags: 0, touched: 0 });
		const m = await solve(enc, ["(= path " + lit(s) + ")"]);
		expect([s, m === null ? "unsat" : "sat"]).toEqual([s, "sat"]);
		expect(m?.path).toBe(s);
	}
});

/** Holes found by hand on 2026-11-18, each with a call that shows it. Z3 must find a call in b but not a. */
const KNOWN: { name: string; a: Rule; b: Rule; overlap?: true }[] = [
	{ name: "combined flag vs denied letter", a: { effect: "allow", tool: "bash", program: "ls", argv: [], extraArgs: true, flags: { deny: ["-r"] } }, b: { effect: "allow", tool: "bash", program: "ls", argv: [], extraArgs: true, flags: { allow: ["-rf"] } } },
	{ name: "dir/** vs dir*", a: { effect: "allow", tool: "edit", pathGlob: env.root + "/src/**" }, b: { effect: "allow", tool: "edit", pathGlob: env.root + "/src*" } },
	{ name: "dir/** vs dir?", a: { effect: "allow", tool: "edit", pathGlob: env.root + "/src/**" }, b: { effect: "allow", tool: "edit", pathGlob: env.root + "/src?" } },
	{ name: "tool * with argv [] vs edit", a: { effect: "allow", tool: "*", argv: [] }, b: { effect: "allow", tool: "edit" } },
	{ name: "bash deny ignores its pathGlob", a: { effect: "allow", tool: "bash", program: "git", argv: ["push"], extraArgs: true, net: true, pathGlob: "/q/**" }, b: { effect: "deny", tool: "bash", program: "git", argv: ["push"], pathGlob: env.root + "/**" }, overlap: true },
	{ name: "edit rules clash whatever their host", a: { effect: "allow", tool: "edit" }, b: { effect: "deny", tool: "edit", host: "build-mac" }, overlap: true },
	{ name: "trust host vs deny on that host", a: { effect: "allow", tool: "bash", host: "build-mac", readonly: true }, b: { effect: "deny", tool: "bash", program: "git", argv: ["status"], host: "build-mac" }, overlap: true },
];

test("a trusted host meets no deny rule for a command that is never read-only", async () => {
	const trust: Rule = { effect: "allow", tool: "bash", host: "build-mac", readonly: true };
	for (const d of [
		{ effect: "deny", tool: "bash", program: "rm" },
		{ effect: "deny", tool: "bash", program: "git", argv: ["push"] },
		{ effect: "ask", tool: "bash", program: "git", argv: ["checkout"] },
	] as Rule[]) {
		const enc = boundsFor([trust, d]);
		expect([d, await solve(enc, [enc.flagDomain(), enc.matches(trust), enc.matches(d)])]).toEqual([d, null]);
		expect(overlaps(trust, d)).toBe(false);
	}
});

test.each(KNOWN.map((k) => [k.name, k] as const))("known hole: %s (z3 finds it, TS answers soundly)", async (_, k) => {
	const enc = boundsFor([k.a, k.b]);
	const m = k.overlap ? await solve(enc, [enc.flagDomain(), enc.matches(k.a), enc.matches(k.b)]) : await bNotA(enc, k.a, k.b);
	expect(m).not.toBeNull();
	if (k.overlap) expect(overlaps(k.a, k.b)).toBe(true);
	else expect(contains(k.a, k.b)).toBe(false);
});

const offered = fc.oneof(rule, command.chain((c) => {
	const rs = rulesFor(c, "args");
	return rs.length ? fc.constantFrom(...rs) : rule;
}));
const encodingAgrees = (e: Env) => async (ss: Subject[], r: Rule) => {
	for (const s of ss) {
		const f = features(s, e);
		const enc = boundsFor([r], { pos: f.pos.length, flags: f.flags.length, touched: f.touched.length });
		const z = (await solve(enc, [enc.pin(f), enc.matches(r)])) !== null;
		const ts = matches(r, s, e);
		if (z !== ts) throw new Error("z3 " + z + ", ts " + ts + " for " + JSON.stringify(r) + " on " + describeSubject(s));
	}
};

test("encoding agrees with TS matches() on parsed bash, ssh and edit subjects", async () => {
	await fc.assert(fc.asyncProperty(subjects, offered, encodingAgrees(env)), { numRuns: Math.ceil(runs / 2) });
}, TIMEOUT);

test("encoding agrees with TS matches() in the project's live roots", async () => {
	const globs = [...ROOT_GLOBS, env.root + "/**", env.root + "/src/**"];
	const rootGlob = fc.tuple(rule, fc.constantFrom(...globs)).map(([r, g]) => ({ ...r, pathGlob: g }) as Rule);
	const fileRule = fc.tuple(fc.constantFrom("allow", "deny"), fc.constantFrom("edit", "write", "*"), fc.constantFrom(...globs)).map(([effect, tool, pathGlob]) => ({ effect, tool, pathGlob }) as Rule);
	await fc.assert(fc.asyncProperty(rootedSubjects, fc.oneof(offered, rootGlob, fileRule), encodingAgrees(rooted)), { numRuns: Math.ceil(runs / 8) });
}, TIMEOUT);

test("contains(a, b) is sound: no call matches b but not a", async () => {
	const found: Mismatch[] = [];
	let incomplete = 0;
	await fc.assert(
		fc.asyncProperty(pair, async ([a, b]) => {
			const enc = boundsFor([a, b]);
			const ts = contains(a, b);
			const m = await bNotA(enc, a, b);
			if (!ts && m === null && a.effect === b.effect) incomplete++;
			if (!ts || m === null) return;
			const hit = replay(m).find((s) => matches(b, s, env) && !matches(a, s, env));
			found.push({ kind: "contains", a, b, confirmed: hit ? describeSubject(hit) : null, model: m });
		}),
		{ numRuns: runs },
	);
	console.log("contains: " + incomplete + " provable containments TS does not prove (incompleteness, allowed)");
	if (found.length) throw new Error(report(found));
}, TIMEOUT);

test("overlaps(allow, deny/ask) is a sound over-approximation, as conflicts() uses it: a call matching both means overlaps is true", async () => {
	const found: Mismatch[] = [];
	let loose = 0;
	let checked = 0;
	await fc.assert(
		fc.asyncProperty(fc.oneof(pair, clash, clash), async ([a, b]) => {
			const enc = boundsFor([a, b]);
			if (a.effect === b.effect || (a.effect !== "allow" && b.effect !== "allow")) return;
			checked++;
			const ts = overlaps(a, b);
			const m = await solve(enc, [enc.flagDomain(), enc.matches(a), enc.matches(b)]);
			if (ts && m === null) loose++;
			if (ts || m === null) return;
			const hit = replay(m).find((s) => matches(a, s, env) && matches(b, s, env));
			found.push({ kind: "overlaps", a, b, confirmed: hit ? describeSubject(hit) : null, model: m });
		}),
		{ numRuns: runs },
	);
	console.log("overlaps: " + checked + " allow × deny/ask pairs checked; " + loose + " pairs TS calls overlapping that no call matches (over-approximation, allowed)");
	if (found.length) throw new Error(report(found));
}, TIMEOUT);
test("V19 (SPEC-decidable): a call Z3 finds in both an allow rule and a deny or ask rule is owed a denial or a review, and no box takes it", async () => {
	let witnessed = 0;
	const failures: string[] = [];
	const boxCtx = { env, cwd: env.root, enabled: true, needsOutside: () => false };
	await fc.assert(
		fc.asyncProperty(clash, async ([a, b]) => {
			const enc = boundsFor([a, b]);
			const m = await solve(enc, [enc.flagDomain(), enc.matches(a), enc.matches(b)]);
			if (!m) return;
			for (const call of replayCalls(m)) {
				const deps = { env, cwd: env.root, rules: [a, b], monitor: new TraceMonitor(env) };
				const prep = prepare(call, deps);
				if (![...prep.subjects, ...(prep.transports ?? [])].some((s) => matches(b, s, env))) continue;
				witnessed++;
				const r = analyse(call, deps);
				const d = (r.final ?? r.pending) as Decision;
				const owed = owedOf(d, buildRequest(call, prep, env.root));
				const owes = b.effect === "deny" && prep.unresolved === undefined ? owed.denied : owed.denied || owed.review === "human";
				if (!owes || d.decision === "allow" || boxable(d, prep, boxCtx).ok)
					failures.push(JSON.stringify(call.input) + " " + b.effect + " -> " + d.decision + " " + d.stage + " owed " + JSON.stringify(owed));
			}
		}),
		{ numRuns: Math.ceil(runs / 4) },
	);
	console.log("owed: " + witnessed + " Z3 witnesses decided");
	expect(witnessed).toBeGreaterThan(0);
	expect(failures.slice(0, 8)).toEqual([]);
}, TIMEOUT);

test("V23 (SPEC-decidable), jobs off: a call Z3 finds inside an allow rule is refused once it leaves a job running", async () => {
	let witnessed = 0;
	let allowedPlain = 0;
	const failures: string[] = [];
	const allow = rule.filter((r) => r.tool !== "edit" && r.tool !== "write").map((r) => ({ ...r, effect: "allow" }) as Rule);
	await fc.assert(
		fc.asyncProperty(allow, fc.nat(3), async (a, k) => {
			const enc = boundsFor([a]);
			const m = await solve(enc, [enc.flagDomain(), enc.matches(a)]);
			if (!m) return;
			for (const call of replayCalls(m)) {
				if (call.tool !== "bash") continue;
				const c = String(call.input.command);
				const deps = { env, cwd: env.root, rules: [a], monitor: new TraceMonitor(env) };
				const plain = analyse(call, deps);
				if (plain.final?.decision === "allow") allowedPlain++;
				const cmd = [`${c} &`, `nohup ${c}`, `${c} & wait`, `setsid ${c}`][k];
				const r = analyse({ tool: "bash", input: { command: cmd } }, deps);
				const d = (r.final ?? r.pending) as Decision;
				if (d.stage === "hard-deny") continue;
				witnessed++;
				if (d.decision !== "deny" || d.stage !== "unsupervised") failures.push(JSON.stringify(cmd) + " -> " + d.decision + " " + d.stage);
			}
		}),
		{ numRuns: Math.ceil(runs / 4) },
	);
	console.log("unsupervised: " + witnessed + " Z3 witnesses wrapped, " + allowedPlain + " allowed unwrapped");
	expect(witnessed).toBeGreaterThan(0);
	expect(allowedPlain).toBeGreaterThan(0);
	expect(failures.slice(0, 8)).toEqual([]);
}, TIMEOUT);

test("V20 (SPEC-decidable): a call Z3 finds inside an exact allow rule is covered only when its flags are the rule's", async () => {
	let witnessed = 0;
	let narrowed = 0;
	const failures: string[] = [];
	const exact = rule
		.filter((r) => r.tool !== "edit" && r.tool !== "write" && !r.readonly)
		.map((r) => ({ ...r, effect: "allow", extraArgs: false }) as Rule);
	await fc.assert(
		fc.asyncProperty(exact, async (a) => {
			const enc = boundsFor([a]);
			const m = await solve(enc, [enc.flagDomain(), enc.matches(a)]);
			if (!m) return;
			for (const call of replayCalls(m)) {
				const prep = prepare(call, { env, cwd: env.root });
				for (const s of prep.subjects) {
					if (s.tool !== "bash" || !matches(a, s, env)) continue;
					witnessed++;
					const saved = a.flags?.allow ?? [];
					const flags = flagsOf(s.cmd);
					const same = flags.every((f) => saved.includes(f)) && saved.every((f) => flags.includes(f)) && !legacyUnseen(s);
					const covered = allowCovers(a, s, env);
					if (!covered) narrowed++;
					if (covered !== same) failures.push(`${JSON.stringify(call.input)} flags ${JSON.stringify(flags)} rule ${JSON.stringify(saved)} covered ${covered}`);
				}
			}
		}),
		{ numRuns: Math.ceil(runs / 4) },
	);
	console.log(`exact: ${witnessed} Z3 witnesses, ${narrowed} narrowed`);
	expect(witnessed).toBeGreaterThan(0);
	expect(failures.slice(0, 8)).toEqual([]);
}, TIMEOUT);

test("V21 (SPEC-decidable): every end of a call Z3 enumerates is kept whole only when it ran, else not at all", async () => {
	// The spec in SMT: kept iff the call ran and every write works. Z3 enumerates every model; each is replayed through commitKeeps.
	let models = 0;
	const failures: string[] = [];
	for (let n = 0; n <= 3; n++) {
		const oks = Array.from({ length: n }, (_, i) => `ok${i}`);
		const vars = ["ran", "aborted", ...oks];
		const head = `(reset)${vars.map((v) => `(declare-const ${v} Bool)`).join("")}(assert (not (and ran aborted)))(define-fun kept () Bool (and ran ${oks.join(" ") || "true"}))`;
		const blocked: string[] = [];
		for (;;) {
			const res = await run(head + blocked.join("") + "(check-sat)");
			if (res === "unsat") break;
			if (res !== "sat") throw new Error(`z3 said ${res}`);
			const out = await run(`(get-value (kept ${vars.join(" ")}))`);
			const m: Record<string, boolean> = {};
			for (const [, k, v] of out.matchAll(/\((\w+) (true|false)\)/g)) m[k] = v === "true";
			models++;
			const status = m.ran ? "ran" : m.aborted ? "aborted" : "not-run";
			const store: number[] = [];
			const keeps: Keep[] = oks.map((o, i) => ({ what: o, write: () => (m[o] ? (store.push(i), { ok: true as const, undo: () => void store.splice(store.indexOf(i), 1) }) : { ok: false as const, reason: "no" }) }));
			const r = commitKeeps(status, keeps);
			const whole = store.length === n && r.written.length === n;
			const none = store.length === 0 && r.written.length === 0;
			if (m.kept ? !whole : !none) failures.push(`${JSON.stringify(m)} -> store ${JSON.stringify(store)}`);
			blocked.push(`(assert (not (and ${vars.map((v) => (m[v] ? v : `(not ${v})`)).join(" ")})))`);
		}
	}
	console.log(`kept: ${models} Z3 models replayed`);
	// 3 call ends × 2^n write outcomes, n = 0..3.
	expect(models).toBe(3 * (1 + 2 + 4 + 8));
	expect(failures).toEqual([]);
}, TIMEOUT);

test("V37 (SPEC-boundary): an edit or write Z3 finds inside an allow rule is never covered when its path is a never-written entry", async () => {
	let witnessed = 0;
	const failures: string[] = [];
	const at = (e: string) => env.home + "/" + e;
	await fc.assert(
		fc.asyncProperty(fc.constantFrom("edit", "write"), fc.constantFrom(...NEVER_WRITTEN), fc.constantFrom("", "/x"), fc.constantFrom("exact", "home", "all", "parent"), async (tool, e, suffix, how) => {
			const p = at(e) + suffix;
			const glob = { exact: p, home: env.home + "/**", all: "/**", parent: p.slice(0, p.lastIndexOf("/")) + "/*" }[how] as string;
			const a = { effect: "allow", tool, pathGlob: glob } as Rule;
			const enc = boundsFor([a]);
			// Z3 finds a call inside the rule at this path, with every effect fact free.
			const m = await solve(enc, [enc.matches(a), "(= path " + lit(p) + ")"]);
			if (!m) return;
			for (const call of replayCalls(m)) {
				const s = { tool: call.tool, path: String(call.input.path) } as Subject;
				witnessed++;
				const f = features(s, env);
				if (!f.neverW) failures.push(p + ": neverW false");
				if (await solve(enc, [enc.matches(a), enc.pin(f)])) failures.push(p + ": the encoding matches it with its own facts");
				if (gateOf(s, [a], env).covered.ok) failures.push(p + " " + how + ": covered");
			}
		}),
		{ numRuns: Math.ceil(runs / 20) },
	);
	console.log("never-written: " + witnessed + " Z3 witnesses");
	expect(witnessed).toBeGreaterThan(0);
	expect(failures.slice(0, 8)).toEqual([]);
}, TIMEOUT);

test("V23 (SPEC-decidable) at T24, jobs on: a Z3 witness inside an allow rule wrapped as `<cmd> &` keeps its verdict with job set and routes box; in ssh h '<cmd> &' it is refused", async () => {
	let witnessed = 0;
	let boxed = 0;
	let remote = 0;
	const failures: string[] = [];
	const allow = rule.filter((r) => r.tool !== "edit" && r.tool !== "write").map((r) => ({ ...r, effect: "allow" }) as Rule);
	await fc.assert(
		fc.asyncProperty(allow, async (a) => {
			const enc = boundsFor([a]);
			const m = await solve(enc, [enc.flagDomain(), enc.matches(a)]);
			if (!m) return;
			for (const call of replayCalls(m)) {
				if (call.tool !== "bash") continue;
				const c = String(call.input.command);
				const deps = { env, cwd: env.root, rules: [a], monitor: new TraceMonitor(env), jobs: true as const };
				const pa = analyse(call, deps);
				const plain = (pa.final ?? pa.pending) as Decision;
				if (plain.stage === "hard-deny") continue;
				witnessed++;
				const bg = { tool: "bash", input: { command: `${c} &` } };
				const r = analyse(bg, deps);
				const d = (r.final ?? r.pending) as Decision;
				if (d.decision !== plain.decision || d.stage !== plain.stage || d.job === undefined) failures.push(`${JSON.stringify(c)} &: ${d.decision} ${d.stage} job ${d.job}, plain ${plain.decision} ${plain.stage}`);
				const prep = prepare(bg, deps);
				if (d.decision === "allow" && outsideReason(d, prep, env, env.root) === undefined) {
					boxed++;
					const route = bashRoute({ decision: d.decision, stage: d.stage, forcedAsk: !!d.forcedAsk, hasUI: true, approved: false, outside: undefined, walled: false, backend: "seatbelt", paused: false, configured: true, enabled: true, job: true });
					if (route !== "box") failures.push(`${JSON.stringify(c)} &: routed ${route}`);
				}
				// The command inside the remote script's single quotes, its own quotes escaped as '\''.
				const rcall = { tool: "bash", input: { command: `ssh h '${c.replace(/'/g, "'\\''")} &'` } };
				// An opaque remote script (not expanded) is asked as at aeb7e07, never a job: not this test's.
				if (!prepare(rcall, deps).remotes?.length) continue;
				const rr = analyse(rcall, deps);
				const rd = (rr.final ?? rr.pending) as Decision;
				if (rd.stage !== "hard-deny" && (rd.decision !== "deny" || rd.stage !== "unsupervised" || rd.job !== undefined)) failures.push(`ssh h '${c} &': ${rd.decision} ${rd.stage}`);
				remote++;
			}
		}),
		{ numRuns: Math.ceil(runs / 4) },
	);
	console.log("jobs on: " + witnessed + " Z3 witnesses wrapped, " + boxed + " allowed and boxed, " + remote + " in a remote script");
	expect(witnessed).toBeGreaterThan(0);
	expect(boxed).toBeGreaterThan(0);
	expect(remote).toBeGreaterThan(0);
	expect(failures.slice(0, 8)).toEqual([]);
}, TIMEOUT);

test("V34 (SPEC-boundary): a call Z3 finds inside an allow rule is never routed to the host on Seatbelt unless it needs the network or a host program", async () => {
	const on = "(assert seatbelt)(assert (not paused))(assert configured)(assert enabled)";
	// Universal: no allowed call with no outside reason and no earlier wall leaves the box on Seatbelt.
	expect(await run(`(reset)${ROUTE_SMT}${on}(assert (not job))(assert (= verdict 0))(assert (not outside))(assert (not walled))(assert (not (= route 0)))(check-sat)`)).toBe("unsat");
	// Linux, or a box that does not work: every verdict keeps the aeb7e07 route.
	expect(await run(`(reset)${ROUTE_SMT}(assert (not job))(assert (or (not seatbelt) (not enabled)))(assert (not (= route 3)))(check-sat)`)).toBe("unsat");
	// T24 (I.job, review G1 F2): a job's call never takes the aeb7e07 route, is blocked wherever it could not run in the
	// box, and a yes on its card runs it boxed or nowhere.
	expect(await run(`(reset)${ROUTE_SMT}(assert job)(assert (= route 3))(check-sat)`)).toBe("unsat");
	expect(await run(`(reset)${ROUTE_SMT}(assert job)(assert (or (not seatbelt) paused (not configured) (not enabled) (not hasUI) outside walled))(assert (not (= route 2)))(check-sat)`)).toBe("unsat");
	expect(await run(`(reset)${ROUTE_SMT}(assert job)(assert approved)(assert (not (= route 0)))(assert (not (= route 2)))(check-sat)`)).toBe("unsat");
	// Each call Z3 finds inside an allow rule, replayed: the TS route is the SMT route at its own facts.
	let witnessed = 0;
	let allowed = 0;
	const failures: string[] = [];
	await fc.assert(
		fc.asyncProperty(command, async (cmd) => {
			const rs = rulesFor(cmd, "args").filter((r) => r.tool === "bash");
			for (const a of rs) {
				const enc = boundsFor([a]);
				const m = await solve(enc, [enc.matches(a)]);
				if (!m) continue;
				for (const call of replayCalls(m)) {
					const deps = { env, cwd: env.root, rules: [a], monitor: new TraceMonitor(env) };
					const an = analyse(call, deps);
					const d = (an.final ?? an.pending) as Decision;
					const prep = prepare(call, deps);
					witnessed++;
					if (d.decision !== "allow" || prep.command === undefined) continue;
					allowed++;
					const out = outsideReason(d, prep, env, env.root);
					const f = prep.subjects.length ? features(prep.subjects[0], env) : undefined;
					const facts: Record<string, boolean> = { monitorStage: false, classifierAsk: d.stage === "fallback" || d.stage === "jev", forcedAsk: !!d.forcedAsk, hasUI: true, approved: false, net: !!f?.net || out === "net", remote: f?.host !== undefined || out === "remote", hostOnly: out === "host-only", publish: out === "publish", walled: false, seatbelt: true, paused: false, configured: true, enabled: true, job: false };
					const pin = Object.entries(facts).map(([k, v]) => (v ? `(assert ${k})` : `(assert (not ${k}))`)).join("");
					if ((await run(`(reset)${ROUTE_SMT}(assert (= verdict 0))${pin}(check-sat)`)) !== "sat") throw new Error("facts unsat");
					const got = await run("(get-value (route))");
					const smt = ROUTES[Number(got.match(/route (\d)/)?.[1])];
					const ts = bashRoute({ decision: "allow", stage: d.stage, forcedAsk: !!d.forcedAsk, hasUI: true, approved: false, outside: out, walled: false, backend: "seatbelt", paused: false, configured: true, enabled: true, job: false });
					if (ts !== smt) failures.push(`${JSON.stringify(call.input)}: ts ${ts}, smt ${smt}`);
					if (ts !== "box" && out === undefined) failures.push(`${JSON.stringify(call.input)}: allowed, no outside reason, routed ${ts}`);
				}
			}
		}),
		{ numRuns: Math.ceil(runs / 20) },
	);
	console.log(`route: ${witnessed} Z3 witnesses, ${allowed} allowed`);
	expect(allowed).toBeGreaterThan(0);
	expect(failures.slice(0, 8)).toEqual([]);
}, TIMEOUT);

test("V32 (SPEC-boundary, T22): a wall card Z3 finds grants only from an attributed write record; each model replays through askFromFacts", async () => {
	expect(await run(`(reset)${WALL_SMT}(assert (not (= ask 0)))(assert (not (and attributed write absolute (not ungrantable))))(check-sat)`)).toBe("unsat");
	const failures: string[] = [];
	let models = 0;
	const blocked: string[] = [];
	for (;;) {
		const res = await run(`(reset)${WALL_SMT}(assert (not (= ask 0)))${blocked.join("")}(check-sat)`);
		if (res === "unsat") break;
		if (res !== "sat") throw new Error(`z3 said ${res}`);
		const out = await run(`(get-value (ask ${WALL_VARS.join(" ")}))`);
		const m: Record<string, string> = {};
		for (const [, k, v] of out.matchAll(/\((\w+) (true|false|\d+)\)/g)) m[k] = v;
		models++;
		const f = Object.fromEntries(WALL_VARS.map((v) => [v, m[v] === "true"])) as Record<(typeof WALL_VARS)[number], boolean>;
		const a = askFromFacts({ ...f, ungrantable: f.ungrantable ? "never list" : undefined, folder: f.inFolder ? { path: "/r", undo: true } : undefined, refused: "/r/x", op: "file-write-create", path: "/r/x", holder: "/r", wider: "/" });
		const code = "told" in a ? 0 : a.kind === "protected" ? (a.onceOnly ? 1 : 2) : a.offers.length + 2;
		if (code !== Number(m.ask)) failures.push(`${JSON.stringify(m)} -> ts ${code}`);
		blocked.push(`(assert (not (and ${WALL_VARS.map((v) => (f[v] ? v : `(not ${v})`)).join(" ")})))`);
	}
	console.log(`wall asks: ${models} Z3 models replayed`);
	// Grant targets: inFolder with git control (protectedName free) or a protected name, 3 x (holderOk, widerOk) 4 = 12;
	// outside: holderOk, widerOk free, already, gitControl, protectedName free = 16.
	expect(models).toBe(28);
	expect(failures).toEqual([]);
}, TIMEOUT);

test("V37 (SPEC-boundary, T22): no folder offer Z3 finds contains a never entry, an exec dir or the home folder", async () => {
	const home = "/Users/pg-z3";
	const henv: Env = { root: "/Users/pg-z3/proj", home, cdpath: false, credentialEnv: {} };
	const entries = [...NEVER_WRITTEN, ...HIDDEN_DIRS, ...HIDDEN_FILES, ...CREDENTIAL_PATHS, ...EXEC_DIRS].map((e) => `${home}/${e}`);
	const b = buildBoundary(henv, {});
	const failures: string[] = [];
	const blocked: string[] = [];
	let witnesses = 0;
	// Gemini review of P1.3, finding 17: the offer check must run on some witness, not only on told ones.
	let offersChecked = 0;
	// Home itself is checked on every offer below; as an entry it would put every target under it.
	const enc = wallOfferSmt(entries);
	for (;;) {
		const res = await run(`(reset)${enc.smt}${blocked.join("")}(check-sat)`);
		if (res === "unsat") break;
		if (res !== "sat") throw new Error(`z3 said ${res}`);
		const [oi, ni, di] = [...(await run("(get-value (oi ni di))")).matchAll(/\((\w+) (\d+)\)/g)].map((x) => Number(x[2]));
		const t = enc.target(oi, ni, di);
		witnesses++;
		const a = wallAsk({ op: "file-write-create", target: t, process: "p", attributed: true }, b, henv);
		if (!("told" in a) && a.kind === "folder") {
			offersChecked++;
			for (const o of a.offers) for (const e of [...entries, home]) if (e === o || e.startsWith(`${o}/`)) failures.push(`${t}: offers ${o}, which holds ${e}`);
		}
		blocked.push(`(assert (not (and (= oi ${oi}) (= ni ${ni}) (= di ${di}))))`);
	}
	console.log(`wall offers: ${witnesses} Z3 targets beside never entries replayed`);
	expect(witnesses).toBeGreaterThan(10);
	expect(offersChecked).toBeGreaterThan(0);
	expect(failures).toEqual([]);
}, TIMEOUT);

test("V33 (SPEC-boundary, T22): an answered or refused key Z3 enumerates is never asked again in its scope", async () => {
	expect(await run(`(reset)${STILL_SMT}(assert (or answered refused))(assert asked)(check-sat)`)).toBe("unsat");
	const failures: string[] = [];
	let models = 0;
	const blocked: string[] = [];
	const ask = { kind: "folder" as const, offers: ["/v/m"], undo: false, refused: "/v/m/x" };
	for (;;) {
		const res = await run(`(reset)${STILL_SMT}${blocked.join("")}(check-sat)`);
		if (res === "unsat") break;
		const out = await run("(get-value (answered refused once asked))");
		const m: Record<string, boolean> = {};
		for (const [, k, v] of out.matchAll(/\((\w+) (true|false)\)/g)) m[k] = v === "true";
		models++;
		const s = new BoxState();
		const key = wallKey(ask);
		if (m.answered) s.answer({ key, scope: "session", kind: "folder", path: "/v/m", undo: false });
		if (m.once) s.answer({ key, scope: "once", kind: "folder", path: "/v/m", undo: false });
		if (m.refused) s.refuse(key);
		if (stillAsked(ask, s) !== m.asked) failures.push(JSON.stringify(m));
		blocked.push(`(assert (not (and ${["answered", "refused", "once"].map((v) => (m[v] ? v : `(not ${v})`)).join(" ")})))`);
	}
	expect(models).toBe(8);
	expect(failures).toEqual([]);
}, TIMEOUT);

test("I.door (SPEC-boundary): no door call Z3 finds runs a refused program or runs without an answer", async () => {
	// Universal: a refused program (by name or real path), one the box can write, or a refused argument is never asked or run.
	expect(await run("(reset)" + DOOR_SMT + "(assert (or refusedName refusedReal boxWritable badArg))(assert (not (= door 0)))(check-sat)")).toBe("unsat");
	// V19: a door call runs only with an answer, and never in a marked session.
	expect(await run("(reset)" + DOOR_SMT + "(assert (= door 2))(assert (or (not answered) marked))(check-sat)")).toBe("unsat");
	// Not a member of this session's runs: refused.
	expect(await run("(reset)" + DOOR_SMT + "(assert (not member))(assert (not (= door 0)))(check-sat)")).toBe("unsat");
	// The TS order is the SMT order at every combination Z3 is asked about.
	const names = ["refuse", "card", "run"] as const;
	type F = Record<(typeof DOOR_VARS)[number], boolean>;
	// Drawn uniformly, a call passes all thirteen refusing facts once in 8192 draws: the generator also draws calls that pass
	// them all (card or run by marked and answered) and calls that fail exactly one, so every verdict is reached.
	const PASS: F = { member: true, hardDenied: false, denyRule: false, refusedName: false, found: true, refusedReal: false, boxWritable: false, badArg: false, serviceStart: false, overBudget: false, ownPane: false, served: true, refusedKey: false, plain: false, marked: false, answered: false };
	const gates = DOOR_VARS.filter((k) => k !== "marked" && k !== "answered" && k !== "plain");
	const free = fc.array(fc.boolean(), { minLength: DOOR_VARS.length, maxLength: DOOR_VARS.length }).map((bits) => Object.fromEntries(DOOR_VARS.map((k, i) => [k, bits[i]])) as F);
	const passing = fc.record({ marked: fc.boolean(), answered: fc.boolean() }).map((o) => ({ ...PASS, ...o }));
	const oneOff = fc.tuple(fc.constantFrom(...gates), fc.boolean(), fc.boolean()).map(([k, marked, answered]) => ({ ...PASS, marked, answered, [k]: !PASS[k] }));
	const seen = new Set<string>();
	await fc.assert(
		fc.asyncProperty(fc.oneof(free, passing, oneOff), async (f) => {
			const pin = DOOR_VARS.map((k) => (f[k] ? "(assert " + k + ")" : "(assert (not " + k + "))")).join("");
			if ((await run("(reset)" + DOOR_SMT + pin + "(check-sat)")) !== "sat") throw new Error("facts unsat");
			const smt = names[Number((await run("(get-value (door))")).match(/door (\d)/)?.[1])];
			seen.add(doorFromFacts(f));
			if (doorFromFacts(f) !== smt) throw new Error("ts " + doorFromFacts(f) + ", smt " + smt + ": " + JSON.stringify(f));
		}),
		{ numRuns: Math.ceil(runs / 20), examples: [[PASS], [{ ...PASS, answered: true }], [{ ...PASS, member: false }]] },
	);
	expect([...seen].sort()).toEqual(["card", "refuse", "run"]);
}, TIMEOUT);

test("SPEC-boundary I.job, I.keep, V23 (T24 P3.2): no door job Z3 finds starts without a card, after a plain-door refusal, or for a setuid, self-sandboxing or unprobed tart program", async () => {
	const { doorJobFromFacts } = await import("../src/door/job.ts");
	// Any plain-door refusal is a door-job refusal.
	expect(await run("(reset)" + DOOR_JOB_SMT + "(assert (= door 0))(assert (= doorJob 1))(check-sat)")).toBe("unsat");
	expect(await run("(reset)" + DOOR_JOB_SMT + "(assert (or setid selfSandbox (and tartRun (not tartOk))))(assert (= doorJob 1))(check-sat)")).toBe("unsat");
	// The helper (not plain), no person, jobs off, a refused key, not in flight: never a card.
	expect(await run("(reset)" + DOOR_JOB_SMT + "(assert (or (not plain) (not hasUI) (not jobsReady) refusedJob (not inFlight)))(assert (= doorJob 1))(check-sat)")).toBe("unsat");
	// I.keep: an answer in scope (answered) or the mark changes nothing: a card exists with each.
	for (const pin of ["(assert answered)(assert (not marked))", "(assert (not answered))(assert marked)"]) expect(await run("(reset)" + DOOR_JOB_SMT + pin + "(assert (= doorJob 1))(check-sat)")).toBe("sat");
	// The TS order is the SMT order on generated fact sets (door facts and door-job facts, tartOk).
	type F = Record<(typeof DOOR_VARS)[number] | (typeof DOOR_JOB_VARS)[number], boolean>;
	const all = [...DOOR_VARS, ...DOOR_JOB_VARS];
	const PASS = { member: true, hardDenied: false, denyRule: false, refusedName: false, found: true, refusedReal: false, boxWritable: false, badArg: false, serviceStart: false, overBudget: false, ownPane: false, served: true, refusedKey: false, plain: true, marked: false, answered: false, inFlight: true, setid: false, selfSandbox: false, tartRun: false, tartOk: false, refusedJob: false, jobsReady: true, hasUI: true } as F;
	const free = fc.array(fc.boolean(), { minLength: all.length, maxLength: all.length }).map((bits) => Object.fromEntries(all.map((k, i) => [k, bits[i]])) as F);
	const oneOff = fc.constantFrom(...all).map((k) => ({ ...PASS, [k]: !PASS[k] }) as F);
	const seen = new Set<string>();
	await fc.assert(
		fc.asyncProperty(fc.oneof(free, oneOff, fc.constant(PASS)), async (f) => {
			const pin = all.map((k) => (f[k] ? "(assert " + k + ")" : "(assert (not " + k + "))")).join("");
			if ((await run("(reset)" + DOOR_JOB_SMT + pin + "(check-sat)")) !== "sat") throw new Error("facts unsat");
			const smt = Number((await run("(get-value (doorJob))")).match(/doorJob (\d)/)?.[1]) === 1 ? "card" : "refuse";
			const { inFlight, setid, selfSandbox, tartRun, tartOk, refusedJob, jobsReady, hasUI, ...door } = f;
			const ts = doorJobFromFacts({ door, inFlight, setid, selfSandbox, tartRun, refusedJob, jobsReady, hasUI }, tartOk);
			seen.add(ts);
			if (ts !== smt) throw new Error("ts " + ts + ", smt " + smt + ": " + JSON.stringify(f));
		}),
		{ numRuns: Math.ceil(runs / 20), examples: [[PASS], [{ ...PASS, setid: true }], [{ ...PASS, plain: false }]] },
	);
	expect([...seen].sort()).toEqual(["card", "refuse"]);
}, TIMEOUT);

test("review P2.2 F20: production facts (builtinFacts) give the kind Z3 gives with push and machine from an independent model", async () => {
	const { builtinFacts } = await import("../src/door/builtin.ts");
	const { oracle } = await import("./door-oracle.ts");
	const { TraceMonitor } = await import("../src/monitor.ts");
	const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgz3b-"));
	try {
		const root = path.join(top, "proj");
		const home = path.join(top, "home");
		fs.mkdirSync(root, { recursive: true });
		fs.mkdirSync(home, { recursive: true });
		const benv = { root, home, cdpath: false };
		const RUN = "toolu_z3b-00000000";
		const BIN: Record<string, string> = { ssh: "/usr/bin/ssh", scp: "/usr/bin/scp", rsync: "/usr/bin/rsync", git: "/usr/bin/git" };
		const HOSTS = ["omarchy-ts", "other", "root@omarchy-ts"];
		const PROG: Record<string, number> = { ssh: 0, scp: 1, rsync: 2, git: 3 };
		const argvs: string[][] = [];
		for (const h of HOSTS)
			for (const opts of [[], ["-p", "2222"], ["-l", "root"], ["-i", path.join(root, "deploy")], ["-T"], ["-o", "ProxyCommand=x"]])
				for (const cmd of ["uptime", "git push origin main", "cd /srv && git push", "npm publish", "echo $HOME", "nohup x &"]) argvs.push(["ssh", ...opts, h, cmd]);
		for (const g of [["push", "origin", "dev"], ["fetch", "origin"], ["status"], ["-C", root, "push"], ["pull"]]) argvs.push(["git", ...g]);
		for (const p of ["scp", "rsync"]) argvs.push([p, path.join(root, "x"), "omarchy-ts:/tmp/"], [p, path.join(root, "x"), path.join(root, "y")]);
		const names = ["refuse", "card", "run-local", "run-pin", "run-machine", "run-session"] as const;
		const seen = new Set<string>();
		for (const argv of argvs)
			for (const machines of [[], ["omarchy-ts"], HOSTS])
				for (const marked of [false, true]) {
					const program = argv[0] as "ssh" | "scp" | "rsync" | "git";
					const ctx = { env: { ...benv }, boundary: { folders: [{ path: root, undo: true, from: "start" as const }] }, rules: [], marked, answers: new Map<string, "once" | "session">(), refused: new Set<string>(), inflight: new Set([RUN]), resolve: (p: string) => BIN[path.basename(p)], exists: (p: string) => fs.existsSync(p), machines: new Set(machines), sandboxes: [], monitor: new TraceMonitor(benv), preflight: async () => ({ ok: true as const }), gitConfig: async () => ({ entries: [], commonDir: path.join(root, ".git") }) };
					const g = await builtinFacts({ run: RUN, pid: 1, cwd: root, argv }, program, ctx);
					const o = oracle(argv);
					const dest = o.dest === undefined ? 9 : HOSTS.indexOf(o.dest);
					const has = o.dest !== undefined && machines.includes(o.dest);
					// Every production fact but push and machine; push from the model, machine from the SMT's own definition.
					const pin =
						BUILTIN_VARS.filter((k) => k !== "push").map((k) => (g.facts[k] ? "(assert " + k + ")" : "(assert (not " + k + "))")).join("") +
						(o.push ? "(assert push)" : "(assert (not push))") +
						`(assert (= prog ${PROG[program]}))(assert (= dest ${dest}))(assert (= answeredMachine ${has ? dest : 99}))(assert ${has ? "hasMachine" : "(not hasMachine)"})(assert ${o.retarget ? "retarget" : "(not retarget)"})`;
					if ((await run("(reset)" + BUILTIN_SMT + pin + "(check-sat)")) !== "sat") throw new Error("facts unsat: " + argv.join(" "));
					const smt = names[Number((await run("(get-value (kind))")).match(/kind (\d)/)?.[1])];
					const ts = builtinFromFacts(g.facts);
					seen.add(ts);
					if (ts !== smt) throw new Error(`ts ${ts}, smt ${smt}: ${argv.join(" ")} machines ${machines.join(",")} marked ${marked}`);
				}
		expect([...seen].sort()).toEqual(["card", "refuse", "run-local", "run-machine"]);
	} finally {
		fs.rmSync(top, { recursive: true, force: true });
	}
}, TIMEOUT);

test("I.budget (SPEC-decidable): no door call Z3 finds over BUDGET_BYTES or BUDGET_ARGS is carded; no plain door call runs without its card", async () => {
	const B = budgetSmt(BUDGET_BYTES, BUDGET_ARGS);
	// Universal: over either limit, the call is refused (door 0), whatever the other facts and answers.
	expect(await run("(reset)" + DOOR_SMT + B + `(assert (or (> bytes ${BUDGET_BYTES}) (> nargs ${BUDGET_ARGS})))(assert (not (= door 0)))(check-sat)`)).toBe("unsat");
	// Not vacuous: at the limits a card is reachable.
	expect(await run("(reset)" + DOOR_SMT + B + `(assert (= bytes ${BUDGET_BYTES}))(assert (= nargs ${BUDGET_ARGS}))(assert (= door 1))(check-sat)`)).toBe("sat");
	// Review P2.3 #13: a character the card cannot show refuses whatever the size; a card needs one it can.
	expect(await run("(reset)" + DOOR_SMT + B + "(assert (not showable))(assert (not (= door 0)))(check-sat)")).toBe("unsat");
	expect(await run("(reset)" + DOOR_SMT + B + "(assert (= door 1))(assert (not showable))(check-sat)")).toBe("unsat");
	// One byte or one word over: refused.
	expect(await run("(reset)" + DOOR_SMT + B + `(assert (= bytes ${BUDGET_BYTES + 1}))(assert (= door 1))(check-sat)`)).toBe("unsat");
	expect(await run("(reset)" + DOOR_SMT + B + `(assert (= nargs ${BUDGET_ARGS + 1}))(assert (= door 1))(check-sat)`)).toBe("unsat");
	// I.keep (KEEP.door once): a plain door call never runs on an answer; it is a card or refused.
	expect(await run("(reset)" + DOOR_SMT + "(assert plain)(assert (= door 2))(check-sat)")).toBe("unsat");
	// herdr into pi's own pane: refused, whatever the answers.
	expect(await run("(reset)" + DOOR_SMT + "(assert ownPane)(assert (not (= door 0)))(check-sat)")).toBe("unsat");
	// Built-in door: over budget and not a local exec is refused.
	expect(await run("(reset)" + BUILTIN_SMT + "(assert overBudget)(assert (not local))(assert (not (= kind 0)))(check-sat)")).toBe("unsat");
}, TIMEOUT);

test("V20: no socket allow Z3 finds names a door-only socket", async () => {
	// Universal: a door-only socket is never allowed and never offered for the session; an unattributed record is no card (V32).
	expect(await run("(reset)" + SOCKET_SMT + "(assert doorOnly)(assert allow)(check-sat)")).toBe("unsat");
	expect(await run("(reset)" + SOCKET_SMT + "(assert doorOnly)(assert offerSession)(check-sat)")).toBe("unsat");
	expect(await run("(reset)" + SOCKET_SMT + "(assert (not attributed))(assert (= ask 2))(check-sat)")).toBe("unsat");
	// An allow needs the session answer, never door per call.
	expect(await run("(reset)" + SOCKET_SMT + "(assert allow)(assert (or (not answered) doorAnswer))(check-sat)")).toBe("unsat");
	// Not vacuous: an allow, a session offer, and a door-only card with door per call are reachable.
	expect(await run("(reset)" + SOCKET_SMT + "(assert allow)(check-sat)")).toBe("sat");
	expect(await run("(reset)" + SOCKET_SMT + "(assert offerSession)(check-sat)")).toBe("sat");
	expect(await run("(reset)" + SOCKET_SMT + "(assert doorOnly)(assert offerDoor)(check-sat)")).toBe("sat");
	// The production functions agree with the encoding on every combination.
	for (let bits = 0; bits < 1 << SOCKET_VARS.length; bits++) {
		const f = Object.fromEntries(SOCKET_VARS.map((k, i) => [k, ((bits >> i) & 1) === 1])) as Record<(typeof SOCKET_VARS)[number], boolean>;
		const v = socketFromFacts(f);
		const ts = { ask: v.ask === "none" ? 0 : v.ask === "told" ? 1 : 2, offerSession: v.ask === "card" && v.session, allow: socketAllowFromFacts(f) };
		const fix = SOCKET_VARS.map((k) => `(assert ${f[k] ? k : `(not ${k})`})`).join("");
		expect([f, await run("(reset)" + SOCKET_SMT + fix + `(assert (not (and (= ask ${ts.ask}) (= offerSession ${ts.offerSession}) (= allow ${ts.allow}))))(check-sat)`)]).toEqual([f, "unsat"]);
	}
}, TIMEOUT);

test("V20 (SPEC-boundary): a machine answer Z3 finds covers only ssh to that machine", async () => {
	// Universal: a run on the machine answer is ssh (prog 0) to the answered destination; never scp, rsync, git or another host.
	expect(await run("(reset)" + BUILTIN_SMT + "(assert (= kind 4))(assert (or (not (= prog 0)) (not (= dest answeredMachine))))(check-sat)")).toBe("unsat");
	// V27: a push that reaches the host is asked or refused, whatever answer exists.
	expect(await run("(reset)" + BUILTIN_SMT + "(assert push)(assert (not local))(assert (not (or (= kind 0) (= kind 1))))(check-sat)")).toBe("unsat");
	// A marked session runs only a local exec without a card.
	expect(await run("(reset)" + BUILTIN_SMT + "(assert marked)(assert (>= kind 3))(check-sat)")).toBe("unsat");
	// V19: every run names its answer in scope.
	expect(await run("(reset)" + BUILTIN_SMT + "(assert (or (and (= kind 2) (not local)) (and (= kind 3) (not pin)) (and (= kind 5) (not session))))(check-sat)")).toBe("unsat");
	// The TS order is the SMT order at every combination Z3 is asked about (machine from the SMT's own definition).
	type F = Record<(typeof BUILTIN_VARS)[number], boolean>;
	const PASS: F = { member: true, badProgram: false, denied: false, badOption: false, badArg: false, stdinScript: false, gitRefused: false, local: false, preflightRefused: false, configRefused: false, overBudget: false, refusedKey: false, push: false, marked: false, mustAsk: false, unexpandable: false, pin: false, session: false };
	const names = ["refuse", "card", "run-local", "run-pin", "run-machine", "run-session"] as const;
	const gates = BUILTIN_VARS.filter((k) => !["marked", "mustAsk", "session", "pin", "local", "unexpandable", "push"].includes(k));
	const tail = fc.record({ marked: fc.boolean(), mustAsk: fc.boolean(), session: fc.boolean(), pin: fc.boolean(), local: fc.boolean(), unexpandable: fc.boolean() });
	const where = fc.record({ prog: fc.integer({ min: 0, max: 3 }), dest: fc.integer({ min: 0, max: 2 }), m: fc.integer({ min: 0, max: 2 }), has: fc.boolean() });
	const facts = fc.oneof(
		tail.map((t) => ({ ...PASS, ...t })),
		fc.tuple(fc.constantFrom(...gates), tail).map(([k, t]) => ({ ...PASS, ...t, [k]: true }) as F),
		fc.array(fc.boolean(), { minLength: BUILTIN_VARS.length, maxLength: BUILTIN_VARS.length }).map((b) => Object.fromEntries(BUILTIN_VARS.map((k, i) => [k, b[i]])) as F),
	);
	const seen = new Set<string>();
	await fc.assert(
		fc.asyncProperty(facts, where, async (f0, w) => {
			const f = { ...f0, push: f0.push && (w.prog === 3 || w.prog === 0) };
			const pin = BUILTIN_VARS.map((k) => (f[k] ? "(assert " + k + ")" : "(assert (not " + k + "))")).join("") + `(assert (= prog ${w.prog}))(assert (= dest ${w.dest}))(assert (= answeredMachine ${w.m}))(assert ${w.has ? "hasMachine" : "(not hasMachine)"})(assert (not retarget))`;
			if ((await run("(reset)" + BUILTIN_SMT + pin + "(check-sat)")) !== "sat") throw new Error("facts unsat");
			const smt = names[Number((await run("(get-value (kind))")).match(/kind (\d)/)?.[1])];
			const machine = w.has && w.prog === 0 && w.dest === w.m && !f.unexpandable;
			const ts = builtinFromFacts({ ...f, machine });
			seen.add(ts);
			if (ts !== smt) throw new Error("ts " + ts + ", smt " + smt + ": " + JSON.stringify({ f, w }));
		}),
		{ numRuns: Math.ceil(runs / 10), examples: [[PASS, { prog: 0, dest: 1, m: 1, has: true }], [{ ...PASS, session: true }, { prog: 3, dest: 0, m: 1, has: false }], [{ ...PASS, pin: true }, { prog: 0, dest: 0, m: 1, has: false }], [{ ...PASS, local: true }, { prog: 3, dest: 0, m: 0, has: false }]] },
	);
	expect([...seen].sort()).toEqual([...names].sort());
}, TIMEOUT);
