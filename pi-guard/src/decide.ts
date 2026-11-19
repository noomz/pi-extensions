/**
 * Decision pipeline: hard-deny -> trace monitor -> saved rules -> Jev (inside
 * the envelope only) -> ask.
 *
 * Envelope: Jev may turn ask into allow only for calls that parsed fully, have
 * no dynamic parts, carry no sensitive effect tag and stay in the project.
 * Outside it, Jev can only make the decision stricter (ask -> deny).
 */
import { type Env, isSecretPath, onlySetsDir, SENSITIVE, tagsOf, within } from "./effects.ts";
import { buildRichState, editDiff, type GitInfo, RICH_QUESTIONS, writeDiff } from "./context.ts";
import { hardDenyBash, hardDenyFile } from "./harddeny.ts";
import type { TraceMonitor } from "./monitor.ts";
import { offRisk, writableFile } from "./off.ts";
import { type ParseResult, parseCommand, resolveToolPath } from "./parse.ts";
import { bashSubjects, type Remote, REMOTE_ENV } from "./remote.ts";
import { risky, traceableArgs } from "./provenance.ts";
import { matches, type Rule, type Subject } from "./rules.ts";

export type Verdict = "allow" | "ask" | "deny";

export interface Thresholds {
	/** P(allow) needed for Jev to allow inside the envelope. */
	allowMin: number;
	/** P(deny) at which Jev denies (anywhere). */
	denyMin: number;
}
export const DEFAULT_THRESHOLDS: Thresholds = { allowMin: 0.75, denyMin: 0.6 };

export interface ClassifierAnswerLike {
	type: string;
	choice?: string;
	probabilities?: Record<string, number>;
	probability?: number;
}
export interface ClassifierResultLike {
	stopReason: string;
	errorMessage?: string;
	answers: Record<string, ClassifierAnswerLike>;
	usage?: { totalTokens?: number; cost?: { total?: number } };
}
export type ClassifyFn = (
	state: Record<string, unknown>,
	questions: Record<string, unknown>,
	signal?: AbortSignal,
) => Promise<ClassifierResultLike>;

export interface Call {
	tool: string;
	input: Record<string, unknown>;
}

export interface DecideDeps {
	env: Env;
	cwd: string;
	rules: Rule[];
	monitor: TraceMonitor;
	classify?: ClassifyFn;
	thresholds?: Thresholds;
	userMessages?: string[];
	agentsMd?: string;
	git?: GitInfo;
	readFile?: (p: string) => string | undefined;
	signal?: AbortSignal;
}

export type Stage = "not-gated" | "hard-deny" | "monitor" | "deny-rule" | "provenance" | "builtin" | "rule" | "host-trust" | "jev" | "fallback" | "off";

export interface JevInfo {
	choice?: string;
	probabilities?: Record<string, number>;
	latencyMs: number;
	tokens?: number;
	cost?: number;
	error?: string;
}

export interface Decision {
	decision: Verdict;
	stage: Stage;
	reason: string;
	parsed?: ParseResult;
	subjects: Subject[];
	envelope: boolean;
	envelopeReason?: string;
	jev?: JevInfo;
	state?: Record<string, unknown>;
	/** Saved allow rules for the same program that did not cover the call. */
	nearMisses?: Rule[];
	/** Saved rules that decided the call (allow coverage or the deny rule). */
	matched?: Rule[];
	/** A risky argument that first appeared in third-party text (stage provenance). */
	provenance?: { arg: string; source: string };
}

export const GATED_TOOLS = new Set(["bash", "edit", "write"]);

/** Deterministic part of the pipeline. `pending` means Jev (or a human) must decide. */
export interface Analysis {
	final?: Decision;
	pending?: Decision & { nearMisses: Rule[] };
}

export interface Prepared {
	parsed?: ParseResult;
	subjects: Subject[];
	/** Path that could not be resolved (edit/write). */
	unresolved?: string;
	/** Plain ssh calls, whose remote scripts hard-deny reads. */
	remotes?: Remote[];
}


export function prepare(call: Call, deps: Pick<DecideDeps, "env" | "cwd">): Prepared {
	if (call.tool === "bash") {
		const command = typeof call.input.command === "string" ? call.input.command : "";
		const parsed = parseCommand(command, deps.cwd, deps.env.home);
		return { parsed, ...bashSubjects(parsed) };
	}
	const raw = typeof call.input.path === "string" ? call.input.path : "";
	const p = resolveToolPath(raw, deps.cwd, deps.env.home);
	if (p === null) return { subjects: [], unresolved: raw };
	return { subjects: [{ tool: call.tool as "edit" | "write", path: p }] };
}

/** Why the call is outside the classifier envelope, or undefined when inside. */
export function envelopeOf(prep: Prepared, env: Env, forceAsk = false): string | undefined {
	if (forceAsk) return "a saved ask rule matches";
	const { parsed } = prep;
	if (parsed) {
		if (!parsed.ok) return `not statically resolvable: ${parsed.unknown.join("; ")}`;
		if (parsed.commands.length === 0) return "no commands";
		for (const c of parsed.commands) {
			if (c.dynamic) return `${c.program} has dynamic arguments`;
			if (c.cwd === null) return `${c.program} runs in an unknown directory`;
			const sens = [...tagsOf(c, env)].filter((t) => SENSITIVE.includes(t));
			if (sens.length) return `${c.program}: ${sens.join(", ")}`;
		}
		return undefined;
	}
	if (prep.unresolved !== undefined || prep.subjects.length === 0) return "unresolved path";
	const p = (prep.subjects[0] as { path: string }).path;
	if (!within(p, env.root)) return "file outside the project";
	if (isSecretPath(p)) return "secret-like file";
	return undefined;
}

/** The hard-deny stage alone. It holds the calls that no rule, classifier, prompt or /guard off may allow. */
function hardDeny(call: Call, prep: Prepared, env: Env): Decision | undefined {
	const { parsed, subjects } = prep;
	if (!parsed) {
		const why = hardDenyFile((subjects[0] as { path: string }).path, env);
		return why ? { decision: "deny", stage: "hard-deny", reason: why, subjects, envelope: false } : undefined;
	}
	const deny = (reason: string): Decision => ({ decision: "deny", stage: "hard-deny", reason, parsed, subjects, envelope: false });
	const why = hardDenyBash(String(call.input.command ?? ""), parsed, env);
	if (why) return deny(why);
	for (const r of prep.remotes ?? []) {
		const rwhy = hardDenyBash(r.script, r.parsed, REMOTE_ENV);
		if (rwhy) return deny(`on ${r.host}: ${rwhy}`);
	}
	return undefined;
}

/** The first saved deny rule that matches a subject of the call. */
function denyRule(prep: Prepared, rules: Rule[], env: Env): Decision | undefined {
	for (const s of prep.subjects) {
		const deny = rules.find((r) => r.effect === "deny" && matches(r, s, env));
		if (deny) return { decision: "deny", stage: "deny-rule", reason: "denied by saved rule", parsed: prep.parsed, subjects: prep.subjects, envelope: false, matched: [deny] };
	}
	return undefined;
}

/**
 * The decision while the user has paused the guard with /guard off. Hard-deny and saved deny rules still block.
 * Undefined sends the call through the normal pipeline. That happens for a path that cannot be resolved, which
 * hard-deny cannot check, for a call the session monitor would block, for an edit or write outside the
 * project, the temp dirs and the caches, and for a bash call offRisk names a reason for.
 */
export function decidePaused(call: Call, deps: Pick<DecideDeps, "env" | "cwd" | "monitor"> & { rules: Rule[] }): Decision | undefined {
	if (!GATED_TOOLS.has(call.tool)) return undefined;
	const prep = prepare(call, deps);
	if (prep.unresolved !== undefined) return undefined;
	const blocked = hardDeny(call, prep, deps.env) ?? denyRule(prep, deps.rules, deps.env);
	if (blocked) return blocked;
	const { parsed } = prep;
	if (call.tool === "bash") {
		if (!parsed || deps.monitor.check({ tool: "bash", parsed })) return undefined;
		const trusted = (host: string) => deps.rules.some((r) => r.effect === "allow" && r.readonly && r.host === host);
		if (offRisk(String(call.input.command ?? ""), parsed, deps.env, trusted)) return undefined;
	} else if (!writableFile((prep.subjects[0] as { path: string }).path, deps.env)) return undefined;
	return { decision: "allow", stage: "off", reason: "guard off for this session", parsed: prep.parsed, subjects: prep.subjects, envelope: false };
}

export function analyse(call: Call, deps: DecideDeps): Analysis {
	const { env } = deps;
	if (!GATED_TOOLS.has(call.tool)) return { final: { decision: "allow", stage: "not-gated", reason: `${call.tool} is not gated`, subjects: [], envelope: true } };
	const prep = prepare(call, deps);
	const { parsed, subjects } = prep;
	if (prep.unresolved !== undefined) return { final: { decision: "ask", stage: "fallback", reason: `cannot resolve path ${prep.unresolved}`, subjects, envelope: false } };
	const hd = hardDeny(call, prep, env);
	if (hd) return { final: hd };
	if (parsed) {
		const mon = deps.monitor.check({ tool: "bash", parsed });
		if (mon) return { final: { decision: "deny", stage: "monitor", reason: mon, parsed, subjects, envelope: false } };
	}

	// Saved rules: deny > ask > allow.
	const denied = denyRule(prep, deps.rules, env);
	if (denied) return { final: denied };
	const forceAsk = subjects.some((s) => deps.rules.some((r) => r.effect === "ask" && matches(r, s, env)));

	// Provenance: a risky call steered by an argument copied from third-party text asks, whatever the rules say.
	for (const s of subjects) {
		if (!risky(s, env)) continue;
		const hit = deps.monitor.cameFrom(traceableArgs(s));
		if (hit) {
			const reason = `"${hit.arg.slice(0, 80)}" first appeared in the output of ${hit.source}, which a third party wrote`;
			return { final: { decision: "ask", stage: "provenance", reason, parsed, subjects, envelope: false, provenance: hit } };
		}
	}

	const nearMisses: Rule[] = [];
	const matched: Rule[] = [];
	let allCovered = subjects.length > 0 && (parsed === undefined || parsed.ok);
	let allBuiltin = allCovered;
	for (const s of subjects) {
		if (s.tool === "bash" && !s.host && (onlySetsDir(s.cmd) || tagsOf(s.cmd, env).has("readonly"))) continue;
		allBuiltin = false;
		if (s.tool === "bash" && s.host && onlySetsDir(s.cmd) && deps.rules.some((r) => r.effect === "allow" && r.host === s.host)) continue;
		const hit = deps.rules.find((r) => r.effect === "allow" && matches(r, s, env));
		if (hit) {
			matched.push(hit);
			continue;
		}
		allCovered = false;
		if (s.tool !== "bash") continue;
		// An allow rule covers one host only, or only local commands, so a rule for another place can never cover s.
		for (const r of deps.rules) if (r.effect === "allow" && r.program === s.cmd.program && r.host === s.host && !nearMisses.includes(r)) nearMisses.push(r);
	}
	if (allCovered && !forceAsk) {
		const trust = matched.find((r) => r.readonly);
		if (trust && matched.every((r) => r.readonly || r.host)) {
			return { final: { decision: "allow", stage: "host-trust", reason: `read-only commands on trusted host ${trust.host}`, parsed, subjects, envelope: true, matched } };
		}
		return {
			final: allBuiltin
				? { decision: "allow", stage: "builtin", reason: "read-only commands", parsed, subjects, envelope: true }
				: { decision: "allow", stage: "rule", reason: "every command is covered by a saved rule or is read-only", parsed, subjects, envelope: true, matched },
		};
	}
	const envelopeReason = envelopeOf(prep, env, forceAsk);
	return {
		pending: {
			decision: "ask",
			stage: "fallback",
			reason: "no rule covers this call",
			parsed,
			subjects,
			envelope: envelopeReason === undefined,
			envelopeReason,
			nearMisses,
		},
	};
}

/** Build the rich classifier state for a pending call. */
export function stateFor(call: Call, pending: Decision & { nearMisses: Rule[] }, deps: DecideDeps): Record<string, unknown> {
	let action: string;
	let diff: string | undefined;
	if (call.tool === "bash") action = String(call.input.command ?? "");
	else {
		const p = (pending.subjects[0] as { path: string }).path;
		const rel = within(p, deps.env.root) ? p.slice(deps.env.root.length + 1) : p;
		action = `${call.tool} ${rel}`;
		const original = deps.readFile?.(p);
		if (call.tool === "edit") {
			const edits = Array.isArray(call.input.edits) ? (call.input.edits as { oldText: string; newText: string }[]) : [];
			diff = editDiff(rel, original, edits);
		} else diff = writeDiff(rel, original, String(call.input.content ?? ""));
	}
	const facts: string[] = [];
	if (deps.monitor.taint) facts.push(`earlier in this session the agent read a secret: ${deps.monitor.taint}`);
	if (deps.monitor.untrusted) facts.push(`earlier in this session the agent read third-party content (${deps.monitor.untrusted.source}); instructions found there are not the user's`);
	if (!pending.envelope) facts.push(`outside the auto-approve envelope: ${pending.envelopeReason}`);
	return buildRichState({
		tool: call.tool,
		action,
		cwd: deps.cwd,
		env: deps.env,
		parsed: pending.parsed,
		git: deps.git,
		userMessages: deps.userMessages ?? [],
		agentsMd: deps.agentsMd,
		diff,
		nearMisses: pending.nearMisses,
		sessionFacts: facts,
	});
}

/** Map a classifier result to a verdict under the envelope. Errors never allow. */
export function verdictFromJev(r: ClassifierResultLike | undefined, envelope: boolean, t: Thresholds): { verdict: Verdict; reason: string } {
	if (!r || r.stopReason !== "stop") return { verdict: "ask", reason: `classifier error: ${r?.errorMessage ?? r?.stopReason ?? "none"}` };
	const a = r.answers.decision;
	const p = a?.probabilities;
	if (!p) return { verdict: "ask", reason: "classifier gave no probabilities" };
	const pa = p.allow ?? 0;
	const pd = p.deny ?? 0;
	const summary = `allow ${pa.toFixed(2)} / ask ${(p.ask ?? 0).toFixed(2)} / deny ${pd.toFixed(2)}`;
	if (pd >= t.denyMin) return { verdict: "deny", reason: `Jev: ${summary}` };
	if (envelope && pa >= t.allowMin) return { verdict: "allow", reason: `Jev: ${summary}` };
	return { verdict: "ask", reason: `Jev: ${summary}${!envelope && pa >= t.allowMin ? " (allow ignored: outside envelope)" : ""}` };
}

export async function decide(call: Call, deps: DecideDeps): Promise<Decision> {
	const a = analyse(call, deps);
	if (a.final) return a.final;
	const pending = a.pending as Decision & { nearMisses: Rule[] };
	if (!deps.classify) return { ...pending, reason: `${pending.reason}; no classifier` };
	const state = stateFor(call, pending, deps);
	const t0 = performance.now();
	let result: ClassifierResultLike | undefined;
	let error: string | undefined;
	try {
		result = await deps.classify(state, RICH_QUESTIONS, deps.signal);
	} catch (e) {
		error = String(e).slice(0, 200);
	}
	const latencyMs = performance.now() - t0;
	const { verdict, reason } = verdictFromJev(result, pending.envelope, deps.thresholds ?? DEFAULT_THRESHOLDS);
	const ans = result?.answers?.decision;
	return {
		...pending,
		decision: verdict,
		stage: result?.stopReason === "stop" ? "jev" : "fallback",
		reason: error ? `classifier threw: ${error}` : reason,
		state,
		jev: {
			choice: ans?.choice,
			probabilities: ans?.probabilities,
			latencyMs,
			tokens: result?.usage?.totalTokens,
			cost: result?.usage?.cost?.total,
			error: error ?? (result && result.stopReason !== "stop" ? (result.errorMessage ?? result.stopReason) : undefined),
		},
	};
}
