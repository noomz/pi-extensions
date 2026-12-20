/** T23 P2.3 Task 14: the provisional door-call budget (SPEC-decidable I.budget, V27). Tests read the constants, never literals. */
import { describe, expect, test } from "bun:test";
import { argBytes, BUDGET_ARGS, BUDGET_BYTES, BUDGET_COMMANDS, BUDGET_PER_PIPELINE, fitsBudget, fitsScript, unshowable } from "../src/budget.ts";
import { parseCommand } from "../src/parse.ts";
import { REMOTE_ENV } from "../src/remote.ts";

const why = (r: ReturnType<typeof fitsBudget>) => (r.ok ? "" : r.why);
const ch = (n: number) => String.fromCodePoint(n);

describe("fitsBudget (I.budget): door calls", () => {
	test("at the limits it fits; one byte or one argument more does not, and the refusal names the limit and the value", () => {
		// argv joined by one space, counted in UTF-8 bytes.
		const at = ["herdr", "x".repeat(BUDGET_BYTES - "herdr ".length)];
		expect(argBytes(at)).toBe(BUDGET_BYTES);
		expect(fitsBudget(at)).toEqual({ ok: true });
		const over = ["herdr", "x".repeat(BUDGET_BYTES - "herdr ".length + 1)];
		expect(fitsBudget(over).ok).toBe(false);
		expect(why(fitsBudget(over))).toContain(String(BUDGET_BYTES));
		expect(why(fitsBudget(over))).toContain(String(BUDGET_BYTES + 1));
		const args = ["p", ...Array.from({ length: BUDGET_ARGS - 1 }, () => "a")];
		expect(args.length).toBe(BUDGET_ARGS);
		expect(fitsBudget(args)).toEqual({ ok: true });
		const more = [...args, "a"];
		expect(fitsBudget(more).ok).toBe(false);
		expect(why(fitsBudget(more))).toContain(String(BUDGET_ARGS));
		expect(why(fitsBudget(more))).toContain(String(BUDGET_ARGS + 1));
	});
	test("multibyte text counts in bytes, not characters", () => {
		const n = Math.floor((BUDGET_BYTES - 2) / 3) + 1;
		expect(fitsBudget(["p", ch(0x4e00).repeat(n)]).ok).toBe(false);
	});
	test("a byte the card cannot show is refused: NUL, C0 (not tab or newline), DEL, C1, and BiDi controls (review F14c)", () => {
		const bad = [0, 1, 0x1b, 0x0d, 0x7f, 0x80, 0x9b, 0x9f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069, 0x200e, 0x200f, 0x061c];
		for (const n of bad) {
			expect([n.toString(16), fitsBudget(["herdr", `a${ch(n)}b`]).ok]).toEqual([n.toString(16), false]);
			expect(unshowable(`a${ch(n)}b`)).toBe(true);
		}
		for (const n of [9, 10, 0xe9, 0x4e00, 0x1f600]) expect([n.toString(16), fitsBudget(["herdr", `a${ch(n)}b`]).ok]).toEqual([n.toString(16), true]);
		const r = fitsBudget(["herdr", "pane", "send-text", "p1", `safe${ch(0x202e)}exe.txt`]);
		expect(why(r)).toContain("U+202E");
		expect(why(r)).toContain("argument 4");
	});
	test("review P2.3 #6: invisible format characters and line or paragraph separators are refused (Cf, Zl, Zp)", () => {
		for (const n of [0x200b, 0x200c, 0x200d, 0x2060, 0xfeff, 0x00ad, 0xe0041, 0xe007f, 0x2028, 0x2029]) {
			expect([n.toString(16), fitsBudget(["herdr", `a${ch(n)}b`]).ok]).toEqual([n.toString(16), false]);
			expect(unshowable(ch(n))).toBe(true);
		}
		expect(why(fitsBudget(["herdr", `a${ch(0xe0041)}`]))).toContain("U+E0041");
	});
	test("the refusal suggests nothing that changes the call's meaning: no split, no script, no dropped option (I.budget)", () => {
		const texts = [why(fitsBudget(["p", "x".repeat(BUDGET_BYTES)])), why(fitsBudget(Array.from({ length: BUDGET_ARGS + 1 }, () => "a"))), why(fitsBudget(["p", ch(0x202e)]))];
		for (const t of texts) {
			expect(t).toMatch(/^pi-guard: /);
			expect(t).not.toMatch(/split|script|instead|try|drop|remove|shorter/i);
		}
	});
});

describe("fitsScript (I.budget): an expanded ssh remote script at the built-in door (review F14c)", () => {
	const parsed = (s: string) => parseCommand(s, REMOTE_ENV.root, REMOTE_ENV);
	test("commands over BUDGET_COMMANDS are refused; at the limit they fit", () => {
		const at = Array.from({ length: BUDGET_COMMANDS }, (_, i) => `echo ${i}`).join("; ");
		expect(fitsScript(parsed(at))).toEqual({ ok: true });
		const r = fitsScript(parsed(`${at}; echo x`));
		expect(r.ok).toBe(false);
		expect(why(r)).toContain(String(BUDGET_COMMANDS));
		expect(why(r)).toContain(String(BUDGET_COMMANDS + 1));
	});
	test("one pipeline over BUDGET_PER_PIPELINE is refused; at the limit it fits", () => {
		const at = Array.from({ length: BUDGET_PER_PIPELINE }, () => "cat").join(" | ");
		expect(fitsScript(parsed(at))).toEqual({ ok: true });
		const r = fitsScript(parsed(`${at} | cat`));
		expect(r.ok).toBe(false);
		expect(why(r)).toContain(String(BUDGET_PER_PIPELINE));
		expect(why(r)).toContain(String(BUDGET_PER_PIPELINE + 1));
	});
	test("a script whose walk ran out of budget is over budget", () => {
		expect(fitsScript({ ...parsed("echo a"), budgetExhausted: true }).ok).toBe(false);
	});
	test("the constants are the provisional ones, no looser than the plan's (Open question 17)", () => {
		expect(BUDGET_BYTES).toBeLessThanOrEqual(4096);
		expect(BUDGET_ARGS).toBeLessThanOrEqual(64);
		expect(BUDGET_COMMANDS).toBeLessThanOrEqual(30);
		expect(BUDGET_PER_PIPELINE).toBeLessThanOrEqual(10);
	});
});
