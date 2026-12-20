/**
 * SPEC-decidable I.budget (T23 P2.3, Open question 17): the door-call budget. Provisional: pending T13 report
 * (~2026-12-23). Every limit is a named constant here and tests read the constants, so the report changes this file
 * only. Names follow src/shadow.ts Measure. At aeb7e07 every herdr call got a card at any size, so any limit refuses only
 * what was asked before (a tightening, V17). The budget applies to door calls only in this step; whole-request cards are
 * T14 (P2.6). A refusal names the limit and the measured value and suggests nothing that changes the call's meaning.
 */
import type { ParseResult } from "./parse.ts";

/** Measure.commands: expanded commands of an ssh remote script at the built-in door. Pending T13 report (~2026-12-23). */
export const BUDGET_COMMANDS = 30;
/** Measure.perPipeline: commands in one pipeline of that script. Pending T13 report (~2026-12-23). */
export const BUDGET_PER_PIPELINE = 10;
/** Measure.bytes: bytes a door card shows (argv joined by one space, UTF-8). Pending T13 report (~2026-12-23). */
export const BUDGET_BYTES = 4096;
/** Words of a door call's argv, the program included. Pending T13 report (~2026-12-23). */
export const BUDGET_ARGS = 64;

export type BudgetFit = { ok: true } | { ok: false; why: string };

const enc = new TextEncoder();
/** The bytes a door card shows for argv. */
export const argBytes = (argv: readonly string[]) => enc.encode(argv.join(" ")).length;

/**
 * A character the card cannot show as itself (review F14c): NUL and the other C0 controls except tab and newline, DEL,
 * C1, the BiDi controls that can make a card read in another order (embeddings, overrides, isolates, the marks), and
 * (review P2.3 #6) every other invisible format character (Cf: zero-width ones, the soft hyphen, tags) and the line and
 * paragraph separators (Zl, Zp). Tab and newline are shown on the card as $'..' escapes (ui.ts shellWord).
 */
const UNSHOWABLE = /[\x00-\x08\x0b-\x1f\x7f-\x9f\u{200e}\u{200f}\u{061c}\u{202a}-\u{202e}\u{2066}-\u{2069}\p{Cf}\p{Zl}\p{Zp}]/u;
export const unshowable = (s: string) => UNSHOWABLE.test(s);
const codePoint = (s: string) => `U+${(s.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}`;

/** I.budget: a door call's argv fits the card. */
export function fitsBudget(argv: readonly string[]): BudgetFit {
	for (let i = 0; i < argv.length; i++) {
		const m = UNSHOWABLE.exec(argv[i]);
		if (m) return { ok: false, why: `pi-guard: the door call cannot be shown on a card: ${i === 0 ? "the program name" : `argument ${i}`} holds ${codePoint(m[0])}` };
	}
	if (argv.length > BUDGET_ARGS) return { ok: false, why: `pi-guard: the door call has ${argv.length} words; a door card shows at most ${BUDGET_ARGS}` };
	const bytes = argBytes(argv);
	if (bytes > BUDGET_BYTES) return { ok: false, why: `pi-guard: the door call is ${bytes} bytes; a door card shows at most ${BUDGET_BYTES}` };
	return { ok: true };
}

/** I.budget: an expanded ssh remote script fits (review F14c). A walk that ran out of budget is over it. */
export function fitsScript(parsed: Pick<ParseResult, "commands" | "budgetExhausted">): BudgetFit {
	if (parsed.budgetExhausted) return { ok: false, why: "pi-guard: the remote script is too long for pi-guard to read" };
	const n = parsed.commands.length;
	if (n > BUDGET_COMMANDS) return { ok: false, why: `pi-guard: the remote script runs ${n} commands; a door card shows at most ${BUDGET_COMMANDS}` };
	const pipes = new Map<number, number>();
	let widest = n ? 1 : 0;
	for (const c of parsed.commands)
		if (c.pipeId !== undefined) {
			const k = (pipes.get(c.pipeId) ?? 0) + 1;
			pipes.set(c.pipeId, k);
			widest = Math.max(widest, k);
		}
	if (widest > BUDGET_PER_PIPELINE) return { ok: false, why: `pi-guard: a pipeline of the remote script runs ${widest} commands; a door card shows at most ${BUDGET_PER_PIPELINE}` };
	return { ok: true };
}
