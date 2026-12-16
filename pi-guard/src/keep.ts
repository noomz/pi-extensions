/**
 * SPEC-decidable V21, I.grant: the kept answers of an allowed call (rules, script pins, egress, vouches, a taint clear,
 * folder and box grants) are staged at the card and written in one step once the call has run, or not at all.
 */
import type { RunStatus } from "./log.ts";

/** One kept answer: what it is, for the log, and how to write it. A write that worked may give the way to take it back. */
export interface Keep {
	what: string;
	write(): { ok: true; undo?: () => void } | { ok: false; reason: string };
}

export interface Committed {
	/** What was written, in order; empty when nothing was. */
	written: string[];
	/** Why nothing was written although the call ran: the first kept answer that could not be. */
	failed?: { what: string; reason: string };
}

/**
 * Writes every kept answer when the call ran, else none. All or none: when one cannot be written, the ones already
 * written are taken back, newest first, and nothing is reported written. pi gives no start signal between the guard's
 * answer and the tool's start, so a call counts as started only once its result arrived (owner decision 2026-12-16).
 */
export function commitKeeps(status: RunStatus, keeps: readonly Keep[]): Committed {
	if (status !== "ran" || keeps.length === 0) return { written: [] };
	const undos: (() => void)[] = [];
	const written: string[] = [];
	for (const k of keeps) {
		let r: ReturnType<Keep["write"]>;
		try {
			r = k.write();
		} catch (e) {
			r = { ok: false, reason: e instanceof Error ? e.message : String(e) };
		}
		if (!r.ok) {
			for (const u of undos.reverse()) {
				try {
					u();
				} catch {}
			}
			return { written: [], failed: { what: k.what, reason: r.reason } };
		}
		if (r.undo) undos.push(r.undo);
		written.push(k.what);
	}
	return { written };
}
