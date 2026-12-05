import type { Decision, Prepared } from "../decide.ts";
import { type Env, tagsOf, within } from "../effects.ts";
import type { BoxCtx, BoxVerdict } from "./types.ts";

/** Stages (and user ask rules) that no box may replace: the call keeps its verdict and card. */
const NEVER_BOXED = new Set<Decision["stage"]>(["hard-deny", "monitor", "deny-rule", "provenance"]);
/** The only stages whose final ask the box may replace. */
const BOXABLE_STAGES = new Set<Decision["stage"]>(["fallback", "jev"]);

/** The parsed commands, always read from the prepared call so boxable and followsBox see the same ones. */
const commandsOf = (prep: Prepared) => prep.parsed?.commands ?? [];

const remoteCall = (d: Decision, prep: Prepared, env: Env) =>
	!!prep.remotes?.length || !!prep.transports?.length || d.subjects.some((s) => s.tool === "bash" && s.host !== undefined) || commandsOf(prep).some((c) => tagsOf(c, env).has("remote-exec"));

const inRoot = (cwd: string, env: Env) => [env.root, ...(env.roots ?? []), ...(env.worktrees ?? [])].some((r) => within(cwd, r));

/** Spec §5: may this decision's ask run in the box instead of showing a card? */
export function boxable(d: Decision, prep: Prepared, ctx: BoxCtx): BoxVerdict {
	const no = (why: Exclude<BoxVerdict, { ok: true }>["why"]): BoxVerdict => ({ ok: false, why });
	if (!ctx.enabled) return no("off");
	if (prep.command === undefined) return no("not-bash");
	if (NEVER_BOXED.has(d.stage) || d.forcedAsk) return no("stage");
	if (d.decision !== "ask") return no("not-ask");
	if (!BOXABLE_STAGES.has(d.stage)) return no("stage");
	if (remoteCall(d, prep, ctx.env)) return no("remote");
	// A call that did not parse is boxable on purpose: it has no tags to read, and the box is what contains it.
	if (commandsOf(prep).some((c) => tagsOf(c, ctx.env).has("net"))) return no("net");
	if (!inRoot(ctx.cwd, ctx.env)) return no("outside-root");
	if (ctx.needsOutside(prep.command)) return no("needs-outside");
	return { ok: true };
}

/** Spec §14, box what follows: an allowed bash call that may change files and does not leave the machine. */
export function followsBox(d: Decision, prep: Prepared, env: Env): boolean {
	if (prep.command === undefined || d.decision !== "allow" || remoteCall(d, prep, env)) return false;
	const tags = commandsOf(prep).map((c) => tagsOf(c, env));
	if (tags.some((t) => t.has("net") || t.has("remote-exec") || t.has("push") || t.has("publish"))) return false;
	return tags.some((t) => !t.has("readonly"));
}

/** Spec §14: after a boxed run, an allowed call that leaves the machine and is not read-only gets a card instead of the auto-allow. */
export function cardedAfterBox(d: Decision, prep: Prepared, env: Env): boolean {
	if (prep.command === undefined || d.decision !== "allow") return false;
	const tags = commandsOf(prep).map((c) => tagsOf(c, env));
	const leaves = remoteCall(d, prep, env) || tags.some((t) => t.has("net") || t.has("remote-exec") || t.has("push") || t.has("publish"));
	return leaves && (tags.length === 0 || tags.some((t) => !t.has("readonly")));
}

/** A Jev verdict that really came from a classifier answer: the cache rule. A "stop" with no probabilities still gets stage "jev". */
export function jevPassed(d: Decision): boolean {
	return d.stage === "jev" && !!d.jev?.probabilities && d.decision !== "deny";
}
