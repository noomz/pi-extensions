/**
 * SPEC-decidable I.route, V26: what the guard does around a run is a property of the request, never of the stage that
 * allowed it. Narrowing a kept answer (V20) moves calls between routes; nothing below may change when it does.
 */
import { withCodeBearingSnapshot } from "./code-bearing.ts";
import type { Decision } from "./decide.ts";
import type { Env } from "./effects.ts";
import { callEnv, gateOf } from "./gate.ts";
import type { ScriptEntry } from "./scripts.ts";

export interface Lifecycle {
	/** Pinned scripts the request runs: registered as active while it runs (SPEC.md V4), whichever route allowed it. */
	activeScripts: ScriptEntry[];
	/**
	 * The request needs no card and no saved rule on any route: every subject is covered by the guard's built-in policy
	 * or a trusted folder. Only then does a scratch place it changed become the session's (Monitor.noteWrote).
	 */
	cardFree: boolean;
	/** A boxed run never gets writable home build caches (owner decision 2026-12-15: take the lower of every route). */
	caches: false;
}

/** A boxed run never gets writable home build caches, whichever route allowed it (owner decision 2026-12-15). */
export const BOX_CACHES = false;

/** env: the env analyse() judged the call in, monitor.fileTrustEnv(env), so folder trust counts only where it decided. */
export function lifecycleOf(d: Decision, env: Env): Lifecycle {
	const active = new Set<ScriptEntry>(d.matchedScripts ?? []);
	for (const m of d.scriptMatches ?? []) if (m.status === "allow") active.add(m.entry);
	const own = withCodeBearingSnapshot(callEnv(d.parsed, env));
	const cardFree =
		d.subjects.length > 0 &&
		(d.parsed === undefined || d.parsed.ok) &&
		d.subjects.every((s) => {
			const { covered } = gateOf(s, [], own);
			return covered.ok && (covered.builtin || covered.dir !== undefined);
		});
	return { activeScripts: [...active], cardFree, caches: BOX_CACHES };
}
