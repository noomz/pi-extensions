/**
 * How far a call may get without a human. One subject at a time this module answers: does it run on its own
 * (covered), may Jev allow it (jevMayAllow), and may an answer be saved as a rule (rememberable). A call takes
 * its strictest subject's answer. Hard-deny, the monitor and saved deny rules run before any of this.
 */
import type { Prepared } from "./decide.ts";
import { fitsJev, TOO_LONG } from "./context.ts";
import { type Env, isSecretPath, onlySetsDir, REMOTE_COPY, type Tag, tagsOf, within } from "./effects.ts";
import type { SimpleCommand } from "./parse.ts";
import { REMOTE_ENV, remoteSetsDir } from "./remote.ts";
import { matches, type Rule, type Subject } from "./rules.ts";

export interface Check {
	ok: boolean;
	why: string;
}

export interface Covered extends Check {
	/** The saved allow rule that covers the subject. */
	rule?: Rule;
	/** Covered by the guard itself (read-only, or only sets the directory), not by a rule or a trusted host. */
	builtin: boolean;
}

export interface Gate {
	covered: Covered;
	jevMayAllow: Check;
	rememberable: Check;
}

/** Tags that keep a call outside the classifier envelope: Jev may never auto-allow them. */
const SENSITIVE: Tag[] = ["net", "push", "publish", "privileged", "write-outside", "secret-read", "inline-code", "remote-exec"];

/** Programs that only print, test or exit, so an unresolved word to them stands for text. */
const OUTPUT_ONLY = new Set(["echo", "printf", "test", "[", "exit"]);

/** Unresolved only in words the program prints or compares, with every redirect resolved (a heredoc has no target). */
function textOnlyDynamic(c: SimpleCommand): boolean {
	return (
		c.textOnly === true &&
		OUTPUT_ONLY.has(c.program) &&
		c.argv0 === c.program &&
		!(c.program === "printf" && c.args[0]?.startsWith("-v")) &&
		c.redirects.every((r) => r.target !== null || r.op.startsWith("<<"))
	);
}

export function sensitiveTags(tags: Set<Tag>): Tag[] {
	return [...tags].filter((t) => SENSITIVE.includes(t));
}

export function gateOf(s: Subject, rules: Rule[], env: Env): Gate {
	if (s.tool !== "bash") {
		const rule = rules.find((r) => r.effect === "allow" && matches(r, s, env));
		const jev = !within(s.path, env.root) ? "file outside the project" : isSecretPath(s.path) ? "secret-like file" : undefined;
		return {
			covered: rule ? { ok: true, why: "covered by a saved rule", rule, builtin: false } : { ok: false, why: "no rule covers it", builtin: false },
			jevMayAllow: jev ? { ok: false, why: jev } : { ok: true, why: "file inside the project" },
			rememberable: { ok: true, why: "a rule may cover it" },
		};
	}
	const c = s.cmd;
	const tags = tagsOf(c, s.host !== undefined ? REMOTE_ENV : env);
	return { covered: coveredBash(s, tags, rules, env), jevMayAllow: jevBash(s, tags), rememberable: rememberableBash(s, tags) };
}

function coveredBash(s: Subject & { tool: "bash" }, tags: Set<Tag>, rules: Rule[], env: Env): Covered {
	if (!s.host && onlySetsDir(s.cmd)) return { ok: true, why: "only sets the directory", builtin: true };
	if (!s.host && tags.has("readonly")) return { ok: true, why: "read-only", builtin: true };
	if (s.host && remoteSetsDir(s.cmd) && rules.some((r) => r.effect === "allow" && r.host === s.host)) return { ok: true, why: `cd on ${s.host}, which has a rule`, builtin: false };
	const rule = rules.find((r) => r.effect === "allow" && matches(r, s, env));
	return rule ? { ok: true, why: "covered by a saved rule", rule, builtin: false } : { ok: false, why: "no rule covers it", builtin: false };
}

/** A command on another host is judged by the local command that carries it (ssh: remote-exec), never by itself. */
function jevBash(s: Subject & { tool: "bash" }, tags: Set<Tag>): Check {
	const c = s.cmd;
	if (s.host) return { ok: false, why: `runs on ${s.host}` };
	if (c.dynamic && !textOnlyDynamic(c)) return { ok: false, why: `${c.program} has dynamic arguments` };
	if (c.cwd === null) return { ok: false, why: `${c.program} runs in an unknown directory` };
	const sens = sensitiveTags(tags);
	if (sens.length) return { ok: false, why: `${c.program}: ${sens.join(", ")}` };
	return { ok: true, why: "resolved, in a known directory, no sensitive effect" };
}

/**
 * Remote commands are arbitrary code elsewhere; remote copies read or write paths on another machine that no
 * local path glob can confine. Neither may be covered by a saved rule (Allow once only).
 */
function rememberableBash(s: Subject & { tool: "bash" }, tags: Set<Tag>): Check {
	if (tags.has("remote-exec")) return { ok: false, why: "runs a command on another machine" };
	if (REMOTE_COPY.has(s.cmd.program) && tags.has("net")) return { ok: false, why: "copies files to or from another machine" };
	return { ok: true, why: "a rule may cover it" };
}

/**
 * Why Jev may not allow the call, or undefined when it may. A bash call is judged by its local commands, so an
 * ssh call is judged by the ssh command and not by what it runs on its host.
 */
export function envelopeOf(prep: Prepared, env: Env, forceAsk = false): string | undefined {
	if (forceAsk) return "a saved ask rule matches";
	const { parsed } = prep;
	if (parsed) {
		if (!parsed.ok) return `not statically resolvable: ${parsed.unknown.join("; ")}`;
		if (parsed.commands.length === 0) return "no commands";
		if (!fitsJev(prep.command ?? "", parsed)) return TOO_LONG;
		for (const cmd of parsed.commands) {
			const jev = gateOf({ tool: "bash", cmd }, [], env).jevMayAllow;
			if (!jev.ok) return jev.why;
		}
		return undefined;
	}
	if (prep.unresolved !== undefined || prep.subjects.length === 0) return "unresolved path";
	const jev = gateOf(prep.subjects[0], [], env).jevMayAllow;
	return jev.ok ? undefined : jev.why;
}
