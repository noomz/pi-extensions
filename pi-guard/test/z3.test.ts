/**
 * Z3 as an independent oracle for the hand-written contains() and overlaps().
 * The encoding of matches() is in test/z3/encode.ts; src/rules-z3.md explains it.
 * Every SAT model is replayed as a concrete call through the TS matches(), so a
 * reported mismatch says whether a real command reproduces it.
 */
import { afterAll, beforeAll, expect, test } from "bun:test";
import fc from "fast-check";
import { init, killThreads } from "z3-solver";
import { DYN, parseCommand } from "../src/parse.ts";
import { bashSubjects } from "../src/remote.ts";
import { contains, matches, overlaps, type Rule, type Subject } from "../src/rules.ts";
import { command, env, rulesFor, runs, simple, WHATS } from "./gen.ts";
import { Encoding, features, flagUniverse, lit } from "./z3/encode.ts";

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
		const s = bashSubjects(parseCommand(cmd, env.root, env.home)).subjects.at(-1);
		if (s) out.push(s);
	}
	return out;
}

// ---------------------------------------------------------------------------
// Generators: structural rules over small shared alphabets, plus offered rules
// ---------------------------------------------------------------------------

const STEMS = [env.root + "/src", env.root, "/tmp"];
const glob = fc.tuple(fc.constantFrom(...STEMS), fc.constantFrom("", "/*", "/**", "*", "?", "**", "/a.ts")).map(([s, t]) => s + t);
const flag = fc.constantFrom("-r", "-f", "-rf", "-fr", "--force", "-n", "-x");
const structural: fc.Arbitrary<Rule> = fc.record(
	{
		effect: fc.constantFrom("allow", "allow", "deny", "ask"),
		tool: fc.constantFrom("bash", "bash", "edit", "write", "*"),
		program: fc.constantFrom("git", "ls"),
		argv: fc.array(fc.constantFrom("push", "status"), { maxLength: 2 }),
		extraArgs: fc.boolean(),
		flags: fc.record({ allow: fc.array(flag, { maxLength: 2 }), deny: fc.array(flag, { maxLength: 2 }) }, { requiredKeys: [] }),
		pathGlob: glob,
		net: fc.boolean(),
		host: fc.constant("mbp14"),
	},
	{ requiredKeys: ["effect", "tool"] },
) as fc.Arbitrary<Rule>;
const readonlyRule = fc.constantFrom("allow", "deny").map((effect) => ({ effect, tool: "bash", host: "mbp14", readonly: true }) as Rule);
/** Rules that can match an edit or write: no program, no argv. */
const fileRule: fc.Arbitrary<Rule> = fc.record(
	{ effect: fc.constantFrom("allow", "deny", "ask"), tool: fc.constantFrom("edit", "write", "*"), pathGlob: glob, host: fc.constant("mbp14") },
	{ requiredKeys: ["effect", "tool"] },
) as fc.Arbitrary<Rule>;
const rule = fc.oneof({ arbitrary: structural, weight: 7 }, { arbitrary: readonlyRule, weight: 1 }, { arbitrary: fileRule, weight: 2 });

/** A rule and a plausibly wider one, so containment is often true. */
const widened = rule.chain((b) =>
	fc
		.record({ prog: fc.boolean(), argv: fc.nat(2), emptyArgv: fc.boolean(), addDeny: fc.option(fc.constantFrom("-r", "-f"), { nil: undefined }), extra: fc.boolean(), allow: fc.boolean(), deny: fc.boolean(), glob: fc.constantFrom<string | null | undefined>(null, undefined, ...STEMS.map((s) => s + "/**")), net: fc.boolean(), star: fc.boolean() })
		.map((w) => {
			const a: Rule = { ...b, flags: b.flags ? { ...b.flags } : undefined };
			if (w.prog) delete a.program;
			if (a.argv) a.argv = a.argv.slice(0, w.argv);
			else if (w.emptyArgv) a.argv = [];
			if (w.addDeny) a.flags = { ...a.flags, deny: [...(a.flags?.deny ?? []), w.addDeny] };
			if (w.extra) a.extraArgs = true;
			if (w.allow && a.flags) delete a.flags.allow;
			if (w.deny && a.flags) delete a.flags.deny;
			if (w.glob === undefined) delete a.pathGlob;
			else if (w.glob !== null) a.pathGlob = w.glob;
			if (w.net) a.net = true;
			if (w.star && !a.readonly) a.tool = "*";
			if (a.flags === undefined) delete a.flags;
			return [a, b] as [Rule, Rule];
		}),
);
const offered = fc
	.tuple(simple, simple, fc.constantFrom(...WHATS), fc.constantFrom(...WHATS), fc.constantFrom(undefined, "mbp14"))
	.chain(([x, y, wa, wb, host]) => {
		const as = rulesFor(x, wa, host);
		const bs = [...rulesFor(x, wb, host), ...rulesFor(y, wb, host)];
		return as.length && bs.length ? fc.tuple(fc.constantFrom(...as), fc.constantFrom(...bs)) : fc.tuple(rule, rule);
	});
const pair = fc.oneof(fc.tuple(rule, rule), widened, offered);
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
	{ name: "edit rules clash whatever their host", a: { effect: "allow", tool: "edit" }, b: { effect: "deny", tool: "edit", host: "mbp14" }, overlap: true },
	{ name: "trust host vs deny on that host", a: { effect: "allow", tool: "bash", host: "mbp14", readonly: true }, b: { effect: "deny", tool: "bash", program: "git", argv: ["status"], host: "mbp14" }, overlap: true },
];

test.each(KNOWN.map((k) => [k.name, k] as const))("known hole: %s (z3 finds it, TS answers soundly)", async (_, k) => {
	const enc = boundsFor([k.a, k.b]);
	const m = k.overlap ? await solve(enc, [enc.flagDomain(), enc.matches(k.a), enc.matches(k.b)]) : await bNotA(enc, k.a, k.b);
	expect(m).not.toBeNull();
	if (k.overlap) expect(overlaps(k.a, k.b)).toBe(true);
	else expect(contains(k.a, k.b)).toBe(false);
});

test("encoding agrees with TS matches() on parsed bash, ssh and edit subjects", async () => {
	const subjects = fc.oneof(
		command.map((c) => bashSubjects(parseCommand(c, env.root, env.home)).subjects),
		simple.map((c) => bashSubjects(parseCommand("ssh mbp14 '" + c + "'", env.root, env.home)).subjects),
		fc.constantFrom("src/a.ts", "srcX", "src", ".env", "a.ts").map((p) => [{ tool: "edit", path: env.root + "/" + p } as Subject]),
		fc.constantFrom("/tmp/a.ts", env.root + "/src/x/a.ts").map((p) => [{ tool: "write", path: p } as Subject]),
	);
	const rules = fc.oneof(rule, command.chain((c) => {
		const rs = rulesFor(c, "args");
		return rs.length ? fc.constantFrom(...rs) : rule;
	}));
	await fc.assert(
		fc.asyncProperty(subjects, rules, async (ss, r) => {
			for (const s of ss) {
				const f = features(s, env);
				const enc = boundsFor([r], { pos: f.pos.length, flags: f.flags.length, touched: f.touched.length });
				const z = (await solve(enc, [enc.pin(f), enc.matches(r)])) !== null;
				const ts = matches(r, s, env);
				if (z !== ts) throw new Error("z3 " + z + ", ts " + ts + " for " + JSON.stringify(r) + " on " + describeSubject(s));
			}
		}),
		{ numRuns: Math.ceil(runs / 2) },
	);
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