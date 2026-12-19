/**
 * SPEC-decidable I.route, V26: what the guard does around a run is a property of the request, never of the stage that
 * allowed it. Narrowing a kept answer (V20) moves calls between routes; nothing below may change when it does.
 */
import { withCodeBearingSnapshot } from "./code-bearing.ts";
import type { Decision, Stage } from "./decide.ts";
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

/**
 * SPEC-boundary V34 (T22): why a bash call needs what the box cannot give, classified before the run as at aeb7e07
 * (src/box/boxable.ts outsideReason): another host, the network, a host program, or a push or publish.
 */
export type Outside = "net" | "remote" | "host-only" | "publish" | "outside-root" | undefined;
export interface RouteInput {
	decision: Decision["decision"];
	stage: Stage;
	/** A saved ask rule or an unclassified service verb matched: a person answers first. */
	forcedAsk: boolean;
	hasUI: boolean;
	/** The call's card was answered yes. */
	approved: boolean;
	outside: Outside;
	/** The command hit a wall before (BoxState.needsOutside) or is related to one that did (BoxState.related). */
	walled: boolean;
	/** The box backend's name. */
	backend: string | undefined;
	paused: boolean;
	/** The config said sandbox "on" at session start. */
	configured: boolean;
	/** The box works this session: self-test and scratch attach passed, and no /guard box off. */
	enabled: boolean;
}
/** box: run it boxed now; card: a person answers first; block: refused; legacy: the aeb7e07 route (planBox's own body). */
export type BashRoute = "box" | "card" | "block" | "legacy";

/** The only stages whose ask is the classifier's own: such an ask asks nothing before a boxed run (give-up 1). */
const CLASSIFIER_ASK = new Set<Stage>(["fallback", "jev"]);

/**
 * SPEC-boundary V34 (T22): on Seatbelt every bash call is boxed first, unless it needs the network or a host program
 * (outside), hit a wall before (walled), or is refused. A card owed to a person stays a card, and its yes runs the call
 * in the box. Linux, /guard off and a session whose box does not work keep the aeb7e07 route for every verdict.
 */
export function bashRoute(i: RouteInput): BashRoute {
	if (i.backend !== "seatbelt" || i.paused || !i.configured || !i.enabled) return "legacy";
	const legacy = i.outside !== undefined || i.walled;
	if (i.decision === "deny") return i.stage === "monitor" && i.hasUI ? (i.approved && !legacy ? "box" : "card") : "block";
	if (legacy) return "legacy";
	if (i.decision === "allow") return "box";
	if (i.forcedAsk || !CLASSIFIER_ASK.has(i.stage)) return i.approved ? "box" : "card";
	return "box";
}
