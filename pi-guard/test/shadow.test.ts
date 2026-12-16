/** SPEC-decidable I.shadow (T13): the proposed pipeline logged beside what was done; no action taken. V17, V27, V30. */
import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { type Decision, type Owed, owedOf, prepare } from "../src/decide.ts";
import type { Env } from "../src/effects.ts";
import { logEntry } from "../src/log.ts";
import { buildRequest, type Request } from "../src/request.ts";
import { type Authority, compareAuthority, type ShadowInput, shadowOf } from "../src/shadow.ts";
import { pct, reportText, summarize } from "../bench/shadow-report.ts";

const TMP = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-shadow-")));
const ROOT = path.join(TMP, "proj");
const HOME = path.join(TMP, "home");
fs.mkdirSync(path.join(ROOT, "scripts"), { recursive: true });
fs.mkdirSync(HOME, { recursive: true });
const SCRIPT = "#!/bin/sh\necho hi\n";
fs.writeFileSync(path.join(ROOT, "scripts", "build.sh"), SCRIPT);
afterAll(() => fs.rmSync(TMP, { recursive: true, force: true }));

const env: Env = { root: ROOT, home: HOME, cdpath: false };
const bytes = (s: string) => new TextEncoder().encode(s).length;

function setup(command: string, over: Partial<Decision> = {}, o: Parameters<typeof owedOf>[2] = {}): { d: Decision; req: Request; owed: Owed } {
	const p = prepare({ tool: "bash", input: { command } }, { env, cwd: ROOT });
	const d: Decision = { decision: "ask", stage: "fallback", reason: "r", parsed: p.parsed, subjects: p.subjects, envelope: false, ...over };
	const req = buildRequest({ tool: "bash", input: { command } }, p, ROOT);
	return { d, req, owed: owedOf(d, req, o) };
}
function shadow(command: string, i: Partial<ShadowInput> & Pick<ShadowInput, "route" | "outcome">, over: Partial<Decision> = {}) {
	const { req, owed } = setup(command, over);
	return shadowOf({ req, owed, env, roles: req.units.map(() => "needs"), codeFiles: [], ...i });
}

describe("measures (I.budget inputs, numbers only)", () => {
	test("units, expanded commands, most per pipeline, needs, bytes of the text", () => {
		const cmd = "ls | grep a | grep b; pnpm test";
		const s = shadow(cmd, { route: "card", outcome: "allow", roles: ["readonly", "needs"] });
		expect(s.measure).toEqual({ units: 2, commands: 4, perPipeline: 3, bytes: bytes(cmd), needs: 1 });
		expect(s.cards).toBe(1);
	});
	test("bytes count the code files the request runs; a file that cannot be sized is unreadable code", () => {
		const cmd = "sh ./scripts/build.sh";
		const f = path.join(ROOT, "scripts", "build.sh");
		expect(shadow(cmd, { route: "card", outcome: "allow", codeFiles: [f, f] }).measure.bytes).toBe(bytes(cmd) + bytes(SCRIPT));
		const gone = shadow(cmd, { route: "card", outcome: "allow", codeFiles: [path.join(ROOT, "nope.sh")] });
		expect(gone).toMatchObject({ codeUnread: true, route: "refuse-undecidable", why: ["unreadable code"] });
	});
	test("an edit counts the text it would show", () => {
		const target = path.join(ROOT, "a.txt");
		const input = { path: target, oldText: "a", newText: "bb" };
		const p = prepare({ tool: "edit", input }, { env, cwd: ROOT });
		const d: Decision = { decision: "ask", stage: "fallback", reason: "r", subjects: p.subjects, envelope: false };
		const req = buildRequest({ tool: "edit", input }, p, ROOT);
		const s = shadowOf({ req, owed: owedOf(d, req), env, route: "card", outcome: "allow", roles: ["needs"], codeFiles: [], input });
		expect(s.measure.bytes).toBe(bytes(req.text) + bytes(target) + 1 + 2);
		expect(s.actual).toEqual({ read: "host", write: "host", reach: "none" });
	});
});

describe("effective authority (V17)", () => {
	test("read-only in the project: reads the host, writes and reaches nothing", () => {
		expect(shadow("ls", { route: "auto", outcome: "allow" }, { decision: "allow" }).actual).toEqual({ read: "host", write: "none", reach: "none" });
	});
	test("network, another host, and the box", () => {
		expect(shadow("curl https://example.com", { route: "card", outcome: "allow" }).actual.reach).toBe("net");
		expect(shadow("ssh build-mac ls", { route: "card", outcome: "allow" }).actual).toMatchObject({ write: "host", reach: "remote" });
		expect(shadow("pnpm test", { route: "box", outcome: "allow", boxRoots: [] }).actual).toEqual({ read: "box", write: "none", reach: "none" });
		expect(shadow("pnpm test", { route: "box", outcome: "allow", boxRoots: [ROOT] }).actual).toEqual({ read: "box", write: "box", reach: "none" });
	});
	test("a blocked call has no authority", () => {
		expect(shadow("pnpm test", { route: "block", outcome: "block" }).actual).toEqual({ read: "none", write: "none", reach: "none" });
	});
	test("looser on any axis is the tripwire; lower is tighter", () => {
		const a: Authority = { read: "box", write: "none", reach: "none" };
		expect(compareAuthority(a, { ...a, write: "box" })).toBe("looser");
		expect(compareAuthority(a, { read: "host", write: "none", reach: "none" })).toBe("looser");
		expect(compareAuthority(a, { read: "none", write: "none", reach: "none" })).toBe("tighter");
		expect(compareAuthority(a, a)).toBe("same");
	});
});

describe("proposed route (plan order: owed, lifetime, then today's route with T14-T16)", () => {
	test("an owed denial is deny, an unsupervised lifetime is refuse, a block stays a block", () => {
		expect(shadow("rm -rf ~", { route: "block", outcome: "block" }, { decision: "deny", stage: "hard-deny" })).toMatchObject({ route: "deny", change: "same" });
		expect(shadow("sleep 60 &", { route: "block", outcome: "block" }, { decision: "deny", stage: "unsupervised" }).route).toBe("deny");
		const { d, req } = setup("sleep 60 &");
		expect(req.lifetime).toBe("outlives");
		const owed = owedOf({ ...d, decision: "ask" }, req);
		expect(shadowOf({ req, owed, env, route: "card", outcome: "allow", roles: ["needs"], codeFiles: [] })).toMatchObject({ route: "refuse", change: "tighter" });
		expect(shadow("pnpm test", { route: "box", outcome: "block", boxRoots: [ROOT] })).toMatchObject({ route: "block", change: "same" });
	});
	test("a refused card stays a card (and is checked for undecidable), so it counts in the budget population", () => {
		expect(shadow("pnpm test", { route: "card", outcome: "block" })).toMatchObject({ route: "card", change: "same", cards: 1, actual: { read: "none", write: "none", reach: "none" } });
		expect(shadow("docker exec box1 ls", { route: "card", outcome: "block" })).toMatchObject({ route: "refuse-undecidable", change: "same" });
	});
	test("box stays box, a covered run stays a run, nothing becomes looser", () => {
		expect(shadow("pnpm test", { route: "box", outcome: "allow", boxRoots: [ROOT] })).toMatchObject({ route: "box", change: "same" });
		expect(shadow("ls", { route: "auto", outcome: "allow" }, { decision: "allow" })).toMatchObject({ route: "run", change: "same" });
	});
	test("T14: an asked request that is unparsed or opaque remote is refused as undecidable", () => {
		const { req, owed } = setup("pnpm test");
		const unparsed = shadowOf({ req: { ...req, parsedOk: false }, owed, env, route: "card", outcome: "allow", roles: ["needs"], codeFiles: [] });
		expect(unparsed).toMatchObject({ route: "refuse-undecidable", why: ["unparsed"], change: "tighter", proposed: { read: "none", write: "none", reach: "none" } });
		expect(shadow("docker exec box1 ls", { route: "card", outcome: "allow" })).toMatchObject({ route: "refuse-undecidable", why: ["opaque remote"] });
	});
	test("T16: a past refusal turns a card-free run into a card; a past approval makes the card offer to keep it", () => {
		expect(shadow("ls", { route: "auto", outcome: "allow", seen: "refused" }, { decision: "allow" })).toMatchObject({ route: "card", why: ["refused before"], change: "tighter" });
		expect(shadow("ls", { route: "auto", outcome: "allow", seen: "approved" }, { decision: "allow" }).route).toBe("run");
		expect(shadow("pnpm test", { route: "card", outcome: "allow", seen: "approved" }).offer).toBe(true);
		expect(shadow("pnpm test", { route: "card", outcome: "allow" }).offer).toBeUndefined();
	});
});

describe("logEntry carries the shadow, and a failing shadow changes nothing (I.shadow: no action taken)", () => {
	const base = (shadowArg?: ShadowInput["sizeOf"] | null) => {
		const { d, req, owed } = setup("sh ./scripts/build.sh");
		return logEntry({
			tool: "bash",
			label: "sh ./scripts/build.sh",
			d,
			outcome: "allow",
			ms: 1,
			env,
			rules: [],
			request: req,
			owed,
			route: "card",
			user: "once",
			...(shadowArg === null ? {} : { shadow: shadowArg ? { sizeOf: shadowArg } : {} }),
		});
	};
	test("with request, owed, env and route the entry has a shadow", () => {
		const e = base();
		expect(e.shadow).toMatchObject({ route: "card", change: "same", measure: { units: 1, commands: 1, needs: 1 } });
		expect(e.shadow?.measure.bytes).toBe(bytes("sh ./scripts/build.sh") + bytes(SCRIPT));
	});
	test("a shadow that throws leaves the entry as it is without one", () => {
		const thrown = base(() => {
			throw new Error("boom");
		});
		expect(thrown.shadow).toBeUndefined();
		const { ms: _a, ...withoutShadow } = base(null);
		const { ms: _b, ...afterThrow } = thrown;
		expect(afterThrow).toEqual(withoutShadow);
	});
});

describe("bench/shadow-report.ts: the T13 reader", () => {
	test("counts routes and changes, flags looser entries, and gives budget percentiles of asked requests", () => {
		const { d, req, owed } = setup("pnpm test");
		const entry = (over: Partial<Parameters<typeof logEntry>[0]>) => logEntry({ tool: "bash", label: "pnpm test", d, outcome: "allow", ms: 1, env, rules: [], request: req, owed, route: "card", shadow: {}, ...over });
		const card = entry({});
		const old = logEntry({ tool: "bash", label: "pnpm test", d, outcome: "allow", ms: 1 });
		const looser = { ...card, shadow: { ...card.shadow!, change: "looser" as const, proposed: { read: "host" as const, write: "host" as const, reach: "net" as const } } };
		const r = summarize([{ session: "s1.jsonl", entries: [card, old, looser] }]);
		expect([r.calls, r.shadowed, r.looser.length, r.asked.length]).toEqual([3, 2, 1, 2]);
		expect([...r.unshadowed]).toEqual([["fallback", 1]]);
		expect(r.routes.get("card → card")).toBe(2);
		const text = reportText(r, "w");
		expect(text).toContain("LOOSER (bug unless a named box replacement, V17): 1");
		expect(text).toContain("s1.jsonl: pnpm test");
		expect(pct([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 90)).toBe(9);
		expect(pct([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 100)).toBe(10);
		expect(pct([], 50)).toBe(0);
	});
});
