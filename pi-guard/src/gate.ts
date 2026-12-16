/**
 * How far a call may get without a human. One subject at a time this module answers: does it run on its own
 * (covered), may Jev allow it (jevMayAllow), and may an answer be saved as a rule (rememberable). A call takes
 * its strictest subject's answer. Hard-deny, the monitor and saved deny rules run before any of this.
 */
import { codeBearingWrite } from "./code-bearing.ts";
import { projectFileReview, trustedFile, type TrustedDir } from "./trusted-dirs.ts";
import type { Prepared } from "./decide.ts";
import { fitsJev, TOO_LONG } from "./context.ts";
import { callNames, type Env, freshWorktree, inProject, mayWriteScratch, onceOnly, onlySetsDir, readableInputs, runsWritten, scratchFile, sensitiveTags, type Tag, tagsOf, textOnlyDynamic } from "./effects.ts";
import { forgeRead } from "./forge.ts";
import { commandGroups, type ParseResult } from "./parse.ts";
import { REMOTE_ENV, remoteSetsDir } from "./remote.ts";
import { allowCovers } from "./grants.ts";
import type { Rule, Subject } from "./rules.ts";

export interface Check {
	ok: boolean;
	why: string;
}

export interface Covered extends Check {
	dir?: TrustedDir;
	role?: "dir" | "readonly";
	/** The saved allow rule that covers the subject. */
	rule?: Rule;
	/** Covered by the guard's built-in policy. */
	builtin: boolean;
}

export interface Gate {
	covered: Covered;
	jevMayAllow: Check;
	rememberable: Check;
}

export function gateOf(s: Subject, rules: Rule[], env: Env): Gate {
	if (s.tool !== "bash") {
		const review = projectFileReview(s.path, env);
		const project = inProject(s.path, env);
		const jev = !project ? "file outside the project" : review?.by === "human" ? review.why : undefined;
		let covered: Covered = { ok: false, why: "no rule covers it", builtin: false };
		if (review) covered.why = review.why;
		else {
			const rule = rules.find((r) => allowCovers(r, s, env));
			const dir = env.trustedDirs?.(env).find((d) => trustedFile(s.path, d, env));
			if (rule) covered = { ok: true, why: "covered by a saved rule", rule, builtin: false };
			else if (dir) covered = { ok: true, why: `file in trusted folder ${dir.path}`, dir, builtin: false };
			else if (project) covered = { ok: true, why: "ordinary project file", builtin: true };
			else if (scratchFile(s.path, env, s.tool === "write")) covered = { ok: true, why: "a file in a scratch dir", builtin: true };
		}
		return {
			covered,
			jevMayAllow: jev ? { ok: false, why: jev } : { ok: true, why: "file inside the project" },
			rememberable: review ? { ok: false, why: review.why } : { ok: true, why: "a rule may cover it" },
		};
	}
	const c = s.cmd;
	if (codeBearingWrite(c, s.host !== undefined ? REMOTE_ENV : env)) {
		const check = { ok: false, why: "shell write to a code-bearing file needs individual review" };
		return { covered: { ...check, builtin: false }, jevMayAllow: check, rememberable: check };
	}
	const tags = tagsOf(c, s.host !== undefined ? REMOTE_ENV : env);
	const once = onceOnly(c, tags);
	return { covered: once ? { ok: false, why: once, builtin: false } : coveredBash(s, tags, rules, env), jevMayAllow: jevBash(s, tags, env), rememberable: once ? { ok: false, why: once } : { ok: true, why: "a rule may cover it" } };
}

function coveredBash(s: Subject & { tool: "bash" }, tags: Set<Tag>, rules: Rule[], env: Env): Covered {
	if (!s.host && onlySetsDir(s.cmd)) return { ok: true, why: "only sets the directory", role: "dir", builtin: true };
	if (!s.host && tags.has("readonly")) return { ok: true, why: "read-only", role: "readonly", builtin: true };
	if (!s.host && tags.has("scratch-write")) return { ok: true, why: "writes only to a scratch dir", builtin: true };
	if (!s.host && !tags.has("secret-read") && readableInputs(s.cmd, env)) {
		if (forgeRead(s.cmd, s.envFixed === true, tags, env)) return { ok: true, why: "reads from the forge", role: "readonly", builtin: true };
		if (freshWorktree(s.cmd, env)) return { ok: true, why: "adds a worktree of the project in a new dir", builtin: true };
	}
	if (s.host && remoteSetsDir(s.cmd) && rules.some((r) => r.effect === "allow" && r.host === s.host)) return { ok: true, why: `cd on ${s.host}, which has a rule`, role: "dir", builtin: false };
	const rule = rules.find((r) => allowCovers(r, s, env));
	return rule ? { ok: true, why: "covered by a saved rule", rule, builtin: false } : { ok: false, why: "no rule covers it", builtin: false };
}

function jevBash(s: Subject & { tool: "bash" }, tags: Set<Tag>, env: Env): Check {
	const c = s.cmd;
	if (s.host) return { ok: false, why: `runs on ${s.host}` };
	if (c.dynamic && !textOnlyDynamic(c)) return { ok: false, why: `${c.program} has dynamic arguments` };
	if (c.cwd === null) return { ok: false, why: `${c.program} runs in an unknown directory` };
	if (tags.has("runs-written")) return { ok: false, why: `${c.program} is ${runsWritten(c, env)}` };
	const sens = sensitiveTags(tags);
	if (sens.length) return { ok: false, why: `${c.program}: ${sens.join(", ")}` };
	return { ok: true, why: "resolved, in a known directory, no sensitive effect" };
}

/**
 * env as a call's own commands see it: the commands that may write under scratch, and a word that may name a scratch
 * path. Include dynamic output commands whose resolved redirect may write before a later command runs.
 */
export function callEnv(parsed: ParseResult | undefined, env: Env): Env {
	if (!parsed) return env;
	const groups = commandGroups(parsed.commands);
	const writers = groups.filter((group) => group.some((c) => (!c.dynamic || textOnlyDynamic(c)) && mayWriteScratch(c, env)));
	const own = writers.length ? { ...env, callWriters: writers } : env;
	if (!env.scratchTainted && !writers.length) return own;
	const named = callNames(groups, own);
	return named === undefined ? own : { ...own, callNames: named };
}

/** Why Jev may not allow the call, or undefined when every subject is inside its envelope. */
export const ASK_RULE_ENVELOPE = "a saved ask rule matches";

/** forced: true for a saved ask rule, or the reason another check forces a card. */
export function envelopeOf(prep: Prepared, outer: Env, forced: boolean | string = false): string | undefined {
	if (forced) return forced === true ? ASK_RULE_ENVELOPE : forced;
	const { parsed } = prep;
	const env = callEnv(parsed, outer);
	if (parsed) {
		if (!parsed.ok) return `not statically resolvable: ${parsed.unknown.join("; ")}`;
		if (parsed.commands.length === 0) return "no commands";
		if (!fitsJev(prep.command ?? "", parsed)) return TOO_LONG;
	} else if (prep.unresolved !== undefined || prep.subjects.length === 0) return "unresolved path";
	for (const subject of prep.subjects) {
		const jev = gateOf(subject, [], env).jevMayAllow;
		if (!jev.ok) return jev.why;
	}
	return undefined;
}
