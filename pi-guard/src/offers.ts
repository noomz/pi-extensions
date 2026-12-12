/**
 * What the prompt may offer to remember. Every option is passed through
 * prepareSave() (S3 narrowing, project confinement, S1), so an option is shown
 * only if save() would accept it and it still covers the approved call.
 */
import path from "node:path";
import { withCodeBearingSnapshot } from "./code-bearing.ts";
import { ambiguousSubcommand, type Env, flagsOf, onlySetsDir, pathArgs, physical, positional, tagsOf, within, writeTargets } from "./effects.ts";
import { callEnv, gateOf } from "./gate.ts";
import { dangerFlags } from "./harddeny.ts";
import { commandGroups, type ParseResult, parseCommand, type SimpleCommand } from "./parse.ts";
import { bashSubjects, REMOTE_ENV, remoteReadonly, remoteSetsDir } from "./remote.ts";
import { matches, type Rule, type Subject, tildePath } from "./rules.ts";
import {
	extractScript,
	hashScript,
	matchScript,
	type PendingMutation,
	prepareScriptSave,
	type ScriptCandidate,
	type ScriptEntry,
	type ScriptMatch,
	type ScriptScope,
	type ScriptTarget,
	type Sha256Digest,
} from "./scripts.ts";
import { prepareSave, type Scope, SUBCOMMAND_PROGRAMS } from "./store.ts";

export type Where = "project" | "global" | "session";
export type What = "exact" | "args" | "wider" | "trust" | "script-exact" | "script-args";
export const WHERES: Where[] = ["project", "global", "session"];
export const WHATS: What[] = ["exact", "args", "wider", "trust", "script-exact", "script-args"];

const RULE_WHATS: readonly ("exact" | "args" | "wider" | "trust")[] = ["exact", "args", "wider", "trust"];
const SCRIPT_WHATS: readonly ("script-exact" | "script-args")[] = ["script-exact", "script-args"];

const RUN_SCRIPT = new Set(["npm", "pnpm", "yarn", "bun"]);

/** Leading positional args that name the subcommand (`test`, `run build`). */
function subcommandPrefix(program: string, pos: string[]): string[] {
	if (!SUBCOMMAND_PROGRAMS.has(program) || pos.length === 0) return [];
	return RUN_SCRIPT.has(program) && pos[0] === "run" && pos[1] ? pos.slice(0, 2) : pos.slice(0, 1);
}

/** Unscoped candidate for one subject. Undefined when that shape does not exist. */
export function candidate(s: Subject, what: What, env: Env): Rule | undefined {
	if (what === "script-exact" || what === "script-args") return undefined;
	if (what === "trust") return s.tool === "bash" && s.host && remoteReadonly(s.cmd) ? { effect: "allow", tool: "bash", host: s.host, readonly: true } : undefined;
	if (s.tool === "bash" && s.host) {
		const local = candidate({ tool: "bash", cmd: s.cmd }, what, REMOTE_ENV);
		return local && { ...local, host: s.host };
	}
	if (s.tool !== "bash") {
		const dir = path.posix.dirname(s.path);
		if (what === "exact") return { effect: "allow", tool: s.tool, pathGlob: s.path };
		if (what === "args") return dir === "/" ? undefined : { effect: "allow", tool: s.tool, pathGlob: `${dir}/**` };
		return within(s.path, env.root) && dir !== env.root ? { effect: "allow", tool: s.tool, pathGlob: `${env.root}/**` } : undefined;
	}
	const c = s.cmd;
	if (c.dynamic || c.via.length || ambiguousSubcommand(c)) return undefined;
	const pos = positional(c);
	const flags = flagsOf(c);
	const net = tagsOf(c, env).has("net") ? { net: true } : {};
	if (what === "exact") return { effect: "allow", tool: "bash", program: c.program, argv: pos, extraArgs: false, ...(flags.length ? { flags: { allow: flags } } : {}), ...net };
	const prefix = subcommandPrefix(c.program, pos);
	const argv = what === "args" ? prefix : prefix.slice(0, -1);
	if (what === "wider" && prefix.length === 0) return undefined;
	const deny = dangerFlags(c.program).filter((f) => !flags.includes(f));
	return { effect: "allow", tool: "bash", program: c.program, argv, extraArgs: true, ...(deny.length ? { flags: { deny } } : {}), ...net };
}

function inProject(s: Subject, env: Env): boolean {
	if (s.tool !== "bash") return within(s.path, env.root);
	const c = s.cmd;
	return [c.cwd, ...pathArgs(c, env), ...writeTargets(c, env)].every((p) => p !== null && within(p, env.root));
}

function scriptInProject(s: Extract<Subject, { tool: "bash" }>, env: Env, physRoot: string): boolean {
	const ok = (p: string | null) => {
		if (p === null) return false;
		if (within(p, env.root) || within(p, physRoot)) return true;
		const real = physical(p);
		return real !== null && within(real, physRoot);
	};
	const c = s.cmd;
	return [c.cwd, ...pathArgs(c, env), ...writeTargets(c, env)].every(ok);
}

/** Candidate with the path scope of `where`, as save() will store it; or why not. */
export function offer(s: Subject, what: What, where: Where, env: Env): { rule?: Rule; reason?: string } {
	const base = candidate(s, what, env);
	if (!base) return { reason: "no such rule for this call" };
	let rule = base;
	if (s.tool === "bash" && !s.host && where !== "global" && inProject(s, env)) rule = { ...rule, pathGlob: `${env.root}/**` };
	const prep = prepareSave(where as Scope, rule, s, env);
	return prep.rule ? { rule: prep.rule } : { reason: prep.reason };
}

export interface ScriptOffer {
	where: Where;
	what: "script-exact" | "script-args";
	entries: ScriptCandidate[];
	targets: Subject[];
}

export interface OfferPlan {
	/** Subjects that need a rule (not covered, not read-only, not `cd`). */
	uncovered: Subject[];
	/** Why nothing can be remembered (only Allow once). */
	reason?: string;
	/** Valid (where, what) pairs with one rule per uncovered subject. */
	options: { where: Where; what: What; rules: Rule[] }[];
	/** Valid (where, what) pairs for checksum-pinned script allowlists. */
	scriptOptions?: ScriptOffer[];
	/** Recognized primary script target (path, runner, current sha256) when eligible. */
	scriptTarget?: { path: string; runner: string | null; sha256: Sha256Digest };
}

export interface PlanOfferOptions {
	scripts?: readonly ScriptEntry[];
	scriptMatches?: readonly ScriptMatch[];
	pendingMutations?: ReadonlyMap<string, PendingMutation>;
	detachedWriterTainted?: boolean;
}

function groupIsPassive(group: readonly SimpleCommand[], env: Env): boolean {
	return group.every((cmd) => onlySetsDir(cmd) || tagsOf(cmd, env).has("readonly"));
}

function scriptCallInvalidReason(
	c: SimpleCommand,
	target: ScriptTarget,
	env: Env,
	opts?: {
		parsed?: ParseResult;
		allGroups?: readonly SimpleCommand[][];
		pendingMutations?: ReadonlyMap<string, PendingMutation>;
		detachedWriterTainted?: boolean;
	},
): string | undefined {
	if (opts?.parsed?.detached) return "call contains a detached background job";
	if (opts?.detachedWriterTainted) return "a detached background writer ran earlier in this session";
	if (c.mayRepeat) return "script runs inside a loop that may execute repeatedly";
	if (opts?.allGroups && opts.allGroups.length > 1) {
		const idx = opts.allGroups.findIndex((g) => g.includes(c));
		if (idx < 0) return "could not locate script command group in compound call";
		for (let i = 0; i < idx; i++) {
			if (!groupIsPassive(opts.allGroups[i], env)) {
				return "an earlier non-readonly command in the same call could modify the script";
			}
		}
		for (let j = idx + 1; j < opts.allGroups.length && opts.allGroups[j].some((cmd) => cmd.piped); j++) {
			if (!groupIsPassive(opts.allGroups[j], env)) {
				return "a concurrent non-readonly command in the same pipeline could modify the script";
			}
		}
	}
	if (opts?.pendingMutations && opts.pendingMutations.size > 0) {
		const targetPaths = [target.realPath, target.invocationPath].filter((p): p is string => typeof p === "string");
		for (const mut of opts.pendingMutations.values()) {
			if (mut.kind === "bash") return "a non-readonly bash call is still in flight";
			const mutPaths = [mut.path, physical(mut.path)].filter((p): p is string => p !== null);
			if (mutPaths.some((mp) => targetPaths.some((tp) => within(tp, mp)))) {
				return `a concurrent file mutation to ${mut.path} is still in flight`;
			}
		}
	}
	return undefined;
}

export function planOffers(
	subjects: Subject[],
	parsed: ParseResult | undefined,
	rules: Rule[],
	outer: Env,
	trusted: boolean,
	opts?: PlanOfferOptions,
): OfferPlan {
	const env = withCodeBearingSnapshot(callEnv(parsed, outer));
	const allGroups = parsed ? commandGroups(parsed.commands) : undefined;
	const scriptMatches: readonly ScriptMatch[] | undefined =
		opts?.scriptMatches ??
		(opts?.scripts?.length
			? subjects.map((s) => {
					if (s.tool !== "bash" || s.host !== undefined) return { status: "none" };
					const groupIndex = allGroups ? allGroups.findIndex((g) => g.includes(s.cmd)) : undefined;
					return matchScript(s, opts.scripts as readonly ScriptEntry[], env, {
						parsed,
						groupIndex: groupIndex !== undefined && groupIndex >= 0 ? groupIndex : undefined,
						allGroups,
						pendingMutations: opts.pendingMutations,
						detachedWriterTainted: opts.detachedWriterTainted,
					});
				})
			: undefined);

	const needing = subjects
		.map((subject, idx) => ({ subject, match: scriptMatches?.[idx] }))
		.filter(({ subject, match }) => {
			// Changed or unverifiable pinned scripts must stay uncovered even when a broad Rule matches (V1, V15).
			if (match?.status === "changed" || match?.status === "unverifiable") return true;
			if (match?.status === "allow") return false;
			return !gateOf(subject, rules, env).covered.ok;
		});
	// A remote cd needs no rule of its own once its host gets one (see gateOf).
	const hostCd = (s: Subject) => s.tool === "bash" && !!s.host && remoteSetsDir(s.cmd);
	const uncoveredPairs = needing.filter(
		({ subject: s }) =>
			!hostCd(s) || !needing.some(({ subject: o }) => o !== s && !hostCd(o) && o.tool === "bash" && o.host === (s as { host?: string }).host),
	);
	const uncovered = uncoveredPairs.map((p) => p.subject);
	const plan: OfferPlan = { uncovered, options: [] };
	if (parsed && !parsed.ok) return { ...plan, reason: "parts of it can't be checked ahead of time" };
	if (uncovered.length === 0) return { ...plan, reason: "nothing left to remember" };

	const unv = uncoveredPairs.find((p): p is { subject: Subject; match: Extract<ScriptMatch, { status: "unverifiable" }> } => p.match?.status === "unverifiable");
	if (unv) return { ...plan, scriptOptions: [], reason: unv.match.reason };

	if (uncovered.some((s) => s.tool === "bash" && tagsOf(s.cmd, env).has("destructive"))) return { ...plan, reason: "commands that delete are approved one at a time" };
	const hosts = new Set(uncovered.map((s) => (s.tool === "bash" ? s.host : undefined)).filter(Boolean));
	for (const s of uncovered) {
		const remember = gateOf(s, rules, env).rememberable;
		if (!remember.ok) return { ...plan, reason: `${remember.why}; approved one at a time` };
	}

	// Recognize local script targets among uncovered subjects (V15: never emit unpinned interpreter Rule offers).
	const recognized = uncovered.map((s) => ({
		subject: s,
		target: s.tool === "bash" && !s.host ? extractScript(s.cmd, env) : undefined,
	}));
	const scriptItems = recognized.filter((r): r is { subject: Extract<Subject, { tool: "bash" }>; target: ScriptTarget } => r.target !== undefined);
	if (scriptItems.length > 0) {
		if (scriptItems.length < uncovered.length) {
			return {
				...plan,
				scriptOptions: [],
				reason: "includes a script and another command; approve once or run separately to allowlist the script",
			};
		}
		const hashedItems: { subject: Extract<Subject, { tool: "bash" }>; target: ScriptTarget; realPath: string; sha256: Sha256Digest; bytes: number }[] = [];
		for (const item of scriptItems) {
			const v4Reason = scriptCallInvalidReason(item.subject.cmd, item.target, env, {
				parsed,
				allGroups,
				pendingMutations: opts?.pendingMutations,
				detachedWriterTainted: opts?.detachedWriterTainted,
			});
			if (v4Reason) return { ...plan, scriptOptions: [], reason: v4Reason };
			if (item.target.realPath === null) {
				return { ...plan, scriptOptions: [], reason: "script file does not exist or cannot be resolved" };
			}
			const hashed = hashScript(item.target.realPath, { requireExecutableShebang: item.target.runner === null });
			if (!hashed.ok) {
				return { ...plan, scriptOptions: [], reason: hashed.reason };
			}
			hashedItems.push({ ...item, realPath: item.target.realPath, sha256: hashed.sha256, bytes: hashed.bytes });
		}

		const first = hashedItems[0];
		plan.scriptTarget = { path: first.realPath, runner: first.target.runner, sha256: first.sha256 };

		const physRoot = physical(env.root) ?? env.root;
		const scriptOptions: ScriptOffer[] = [];
		let firstRejection: string | undefined;

		for (const where of WHERES) {
			if (where === "project" && !trusted) continue;
			for (const what of SCRIPT_WHATS) {
				const entriesByKey = new Map<string, { entry: ScriptCandidate; target: Subject }>();
				let ok = true;
				for (const item of hashedItems) {
					const invocationPath = item.target.invocationPath !== item.realPath ? item.target.invocationPath : undefined;
					const allowArgs = what === "script-args";
					const pathGlob = where !== "global" && scriptInProject(item.subject, env, physRoot) ? `${physRoot}/**` : undefined;
					const net = tagsOf(item.subject.cmd, env).has("net") ? true : undefined;
					const cand: ScriptCandidate = {
						path: item.realPath,
						...(invocationPath !== undefined ? { invocationPath } : {}),
						sha256: item.sha256,
						runner: item.target.runner,
						runnerFlags: [...item.target.runnerFlags],
						allowArgs,
						...(!allowArgs ? { exactArgs: [...item.target.scriptArgs] } : {}),
						...(pathGlob !== undefined ? { pathGlob } : {}),
						...(net ? { net: true } : {}),
						bytes: item.bytes,
					};
					const prep = prepareScriptSave(where as ScriptScope, cand, item.subject, env);
					if (!prep.entry) {
						firstRejection ??= prep.reason;
						ok = false;
						break;
					}
					const { scope: _scope, ...normalized } = prep.entry;
					const key = JSON.stringify(normalized);
					if (!entriesByKey.has(key)) entriesByKey.set(key, { entry: normalized, target: item.subject });
				}
				if (ok && entriesByKey.size > 0) {
					const vals = [...entriesByKey.values()];
					scriptOptions.push({
						where,
						what,
						entries: vals.map((v) => v.entry),
						targets: vals.map((v) => v.target),
					});
				}
			}
		}

		plan.scriptOptions = scriptOptions;
		if (scriptOptions.length === 0) {
			plan.reason = firstRejection ?? "no script allowlist passes the safety checks for this call";
		}
		return plan;
	}

	for (const where of WHERES) {
		if (where === "project" && (!trusted || hosts.size)) continue;
		for (const what of RULE_WHATS) {
			if (what === "trust") {
				// One trust rule covers every uncovered command when they all run read-only on one host.
				const t = hosts.size === 1 ? offer(uncovered[0], "trust", where, env) : {};
				if (t.rule && uncovered.every((s) => matches(t.rule as Rule, s, env))) plan.options.push({ where, what, rules: [t.rule] });
				continue;
			}
			const got = uncovered.map((s) => offer(s, what, where, env));
			// A command that may run in several dirs gives the same rule once per dir.
			if (got.every((g) => g.rule)) plan.options.push({ where, what, rules: [...new Map(got.map((g) => [JSON.stringify(g.rule), g.rule as Rule])).values()] });
		}
	}
	// "wider" that came out identical to "any args" adds nothing.
	plan.options = plan.options.filter((o) => {
		if (o.what !== "wider") return true;
		const args = plan.options.find((x) => x.where === o.where && x.what === "args");
		return !args || JSON.stringify(args.rules) !== JSON.stringify(o.rules);
	});
	if (plan.options.length === 0) plan.reason = "no rule both passes the safety checks and covers this exact call";
	return plan;
}

/** Default WHAT for a WHERE: script-exact for script offers; any args when the call has args past its subcommand, else exact. */
export function defaultWhat(plan: OfferPlan, where: Where): What | undefined {
	const scriptWhats = (plan.scriptOptions ?? []).filter((o) => o.where === where).map((o) => o.what);
	if (scriptWhats.length > 0) {
		return scriptWhats.includes("script-exact") ? "script-exact" : scriptWhats[0];
	}
	const whats = plan.options.filter((o) => o.where === where).map((o) => o.what);
	const hasExtra = plan.uncovered.some((s) => s.tool !== "bash" || positional(s.cmd).length > subcommandPrefix(s.cmd.program, positional(s.cmd)).length || flagsOf(s.cmd).length > 0);
	const pref: What[] = hasExtra ? ["trust", "args", "exact"] : ["trust", "exact", "args"];
	return pref.find((w) => whats.includes(w)) ?? whats[0];
}

/** Preview lines for the Remember step of a script allowlist option. */
export function scriptExamples(
	target: ScriptTarget | Subject,
	entry: ScriptCandidate,
	env: Env,
): { covers: string[]; asks: string[] } {
	const displayEnv: Env = {
		...env,
		root: physical(env.root) ?? env.root,
		home: physical(env.home) ?? env.home,
	};
	const displayPath = tildePath(entry.invocationPath ?? entry.path, displayEnv);
	const head = entry.runner ? [entry.runner, ...entry.runnerFlags, displayPath].join(" ") : displayPath;
	const scriptArgs =
		"tool" in target
			? target.tool === "bash"
				? (extractScript(target.cmd, env)?.scriptArgs ?? entry.exactArgs ?? [])
				: (entry.exactArgs ?? [])
			: target.scriptArgs;
	const exact = scriptArgs.length ? `${head} ${scriptArgs.join(" ")}` : head;
	const altArg = scriptArgs.includes("--other") ? "--extra" : "--other";
	const changeLine = `if ${displayPath} changes`;
	if (entry.allowArgs) {
		return {
			covers: [exact, `${head} ${altArg}`],
			asks: [changeLine, `${head}; rm -rf src`],
		};
	}
	return {
		covers: [exact],
		asks: [`${head} ${altArg}`, changeLine],
	};
}

/** Does the rule set (plus read-only/cd commands) cover every command of this text? */
export function coversText(text: string, rules: Rule[], cwd: string, env: Env): boolean {
	const parsed = parseCommand(text, cwd, env);
	if (!parsed.ok || parsed.commands.length === 0) return false;
	const own = callEnv(parsed, env);
	return bashSubjects(parsed, text).subjects.every((s) => gateOf(s, rules, own).covered.ok);
}

/** Example calls for the Remember step, split by whether the new rule would cover them. */
export function examples(call: string, rules: Rule[], cwd: string, env: Env, saved: Rule[] = []): { covers: string[]; asks: string[] } {
	const parsed = parseCommand(call, cwd, env);
	const main = parsed.commands.filter((c) => !c.alt && !onlySetsDir(c)).map((c) => [c.program, ...c.args].join(" ")).join(" && ") || call;
	const rel = cwd === env.root ? env.root : cwd;
	const tilde = within(rel, env.home) ? `~${rel.slice(env.home.length)}` : rel;
	const all = [...rules, ...saved];
	const out = { covers: [] as string[], asks: [] as string[] };
	for (const t of [main, `cd ${tilde} && ${main}`, `${main} --update`, `${main}; rm -rf src`]) {
		(coversText(t, all, cwd, env) ? out.covers : out.asks).push(t);
	}
	return out;
}
