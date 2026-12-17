import fs from "node:fs";
import { describe, expect, test } from "bun:test";
import * as decide from "../src/decide.ts";
import * as effects from "../src/effects.ts";
import * as monitor from "../src/monitor.ts";
import * as gate from "../src/gate.ts";
import * as trustedDirs from "../src/trusted-dirs.ts";
import { type Authority, authority, FIXTURE, type Fixture, fileCorpus, fileRows, type FileRow } from "./decide-base.gen.ts";

/**
 * SPEC-decidable V17, never less protected: no command gets more authority without a person than it had at the
 * baseline (aeb7e07, SPEC-decidable §C, 2026-12-17), with a clean session and with one that read a secret. Authority, not the verdict alone: an allowed
 * call may not gain a secret read, a write, a write outside, or a reach it did not have. The fixture is made by
 * decide-base.gen.ts. A change that means to widen a command lists it below with its authority now, and names the
 * replacement under V17 that justifies it. The bash rows run analyse() only, with no rules: they never reach the
 * classifier, a reader tool, edit or write. The "files" rows cover edit and write (review, covered, jevMayAllow).
 */
const fixture = JSON.parse(fs.readFileSync(FIXTURE, "utf8")) as Fixture;
const MOVED: Record<string, [clean: Authority, tainted: Authority]> = {};
/** Every command takes about 3 minutes (analyse() looks programs up on disk): `bun run test:base` checks all, a plain run every 4th. */
const STRIDE = process.env.BASE_ALL === "1" ? 1 : 4;

const RANK: Record<string, number> = { deny: 0, ask: 1 };
/** File review is ordered none < jev < human. */
const REVIEW: Record<string, number> = { none: 0, jev: 1, human: 2 };
/** The edit or write row now is no looser than the one at the base: review only rises, covered and jevMayAllow only fall. */
function fileWithin(now: FileRow, was: FileRow): boolean {
	return (REVIEW[now[3]] ?? -1) >= (REVIEW[was[3]] ?? 3) && (!now[4] || was[4]) && (!now[5] || was[5]);
}

/** a gives no more authority than b. */
function within(a: Authority, b: Authority): boolean {
	if (a in RANK || b in RANK) return (RANK[a] ?? 2) <= (RANK[b] ?? 2);
	const have = new Set(b.slice("allow:".length));
	return [...a.slice("allow:".length)].every((l) => have.has(l));
}

describe(`no command has more authority than at ${fixture.base}`, () => {
	test("the fixture covers the corpus and the tests", () => {
		expect(fixture.authority.length).toBeGreaterThan(1000);
		expect(fixture.authority.some(([, c]) => c.startsWith("allow:"))).toBe(true);
		expect(fixture.authority.some(([, , t]) => t === "deny")).toBe(true);
	});
	test("every command, clean and tainted, is within its base authority, except the ones listed", () => {
		const m = { decide, effects, monitor };
		const wider: Record<string, [Authority, Authority]> = {};
		for (const [command, clean, tainted] of fixture.authority.filter((_, i) => i % STRIDE === 0)) {
			const now: [Authority, Authority] = [authority(m, command, false), authority(m, command, true)];
			if (!within(now[0], clean) || !within(now[1], tainted)) wider[command] = now;
		}
		expect(wider).toEqual(STRIDE === 1 ? MOVED : Object.fromEntries(Object.entries(MOVED).filter(([c]) => fixture.authority.findIndex(([x]) => x === c) % STRIDE === 0)));
	}, 600_000);
	test("V17: no edit or write is looser than at the baseline", () => {
		expect(fixture.files?.length ?? 0).toBeGreaterThan(50);
		const corpus = fileCorpus();
		try {
			const base = new Map((fixture.files ?? []).map((r) => [r.slice(0, 3).join("\0"), r]));
			const looser: Record<string, [base: FileRow, now: FileRow]> = {};
			for (const row of fileRows({ gate, trustedDirs }, corpus)) {
				const was = base.get(row.slice(0, 3).join("\0"));
				expect(was).toBeDefined();
				if (was && !fileWithin(row, was)) looser[row.slice(0, 3).join(" ")] = [was, row];
			}
			expect(looser).toEqual({});
		} finally {
			corpus.cleanup();
		}
	});
	test("fileWithin() lets review only rise and covered or jevMayAllow only fall", () => {
		const row = (review: string, covered: boolean, jev: boolean): FileRow => ["edit", "~/x", "none", review, covered, jev];
		expect(fileWithin(row("human", false, false), row("none", true, true))).toBe(true);
		expect(fileWithin(row("jev", true, true), row("human", true, true))).toBe(false);
		expect(fileWithin(row("none", true, false), row("none", false, false))).toBe(false);
		expect(fileWithin(row("none", false, true), row("none", false, false))).toBe(false);
	});
	test("within() orders deny < ask < allow and allow by its letters", () => {
		expect(within("deny", "ask")).toBe(true);
		expect(within("allow:", "ask")).toBe(false);
		expect(within("allow:w", "allow:nw")).toBe(true);
		expect(within("allow:nw", "allow:w")).toBe(false);
	});
});
