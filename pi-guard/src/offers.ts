/**
 * What the prompt may offer to remember. Every option is passed through
 * prepareSave() (S3 narrowing, project confinement, S1), so an option is shown
 * only if save() would accept it and it still covers the approved call.
 */
import path from "node:path";
import { ambiguousSubcommand, type Env, flagsOf, onceOnly, onlySetsDir, pathArgs, positional, tagsOf, within, writeTargets } from "./effects.ts";
import { dangerFlags } from "./harddeny.ts";
import { type ParseResult, parseCommand } from "./parse.ts";
import { bashSubjects, REMOTE_ENV, remoteReadonly } from "./remote.ts";
import { matches, type Rule, type Subject } from "./rules.ts";
import { prepareSave, type Scope, SUBCOMMAND_PROGRAMS } from "./store.ts";

export type Where = "project" | "global" | "session";
export type What = "exact" | "args" | "wider" | "trust";
export const WHERES: Where[] = ["project", "global", "session"];
export const WHATS: What[] = ["exact", "args", "wider", "trust"];

const RUN_SCRIPT = new Set(["npm", "pnpm", "yarn", "bun"]);

/** Leading positional args that name the subcommand (`test`, `run build`). */
function subcommandPrefix(program: string, pos: string[]): string[] {
	if (!SUBCOMMAND_PROGRAMS.has(program) || pos.length === 0) return [];
	return RUN_SCRIPT.has(program) && pos[0] === "run" && pos[1] ? pos.slice(0, 2) : pos.slice(0, 1);
}

/** Unscoped candidate for one subject. Undefined when that shape does not exist. */
export function candidate(s: Subject, what: What, env: Env): Rule | undefined {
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

/** Candidate with the path scope of `where`, as save() will store it; or why not. */
export function offer(s: Subject, what: What, where: Where, env: Env): { rule?: Rule; reason?: string } {
	const base = candidate(s, what, env);
	if (!base) return { reason: "no such rule for this call" };
	let rule = base;
	if (s.tool === "bash" && !s.host && where !== "global" && inProject(s, env)) rule = { ...rule, pathGlob: `${env.root}/**` };
	const prep = prepareSave(where as Scope, rule, s, env);
	return prep.rule ? { rule: prep.rule } : { reason: prep.reason };
}

export interface OfferPlan {
	/** Subjects that need a rule (not covered, not read-only, not `cd`). */
	uncovered: Subject[];
	/** Why nothing can be remembered (only Allow once). */
	reason?: string;
	/** Valid (where, what) pairs with one rule per uncovered subject. */
	options: { where: Where; what: What; rules: Rule[] }[];
}

export function needsRule(s: Subject, rules: Rule[], env: Env): boolean {
	if (s.tool === "bash" && !s.host && (onlySetsDir(s.cmd) || tagsOf(s.cmd, env).has("readonly"))) return false;
	if (s.tool === "bash" && s.host && onlySetsDir(s.cmd) && rules.some((r) => r.effect === "allow" && r.host === s.host)) return false;
	return !rules.some((r) => r.effect === "allow" && matches(r, s, env));
}

export function planOffers(subjects: Subject[], parsed: ParseResult | undefined, rules: Rule[], env: Env, trusted: boolean): OfferPlan {
	const needing = subjects.filter((s) => needsRule(s, rules, env));
	// A remote cd needs no rule of its own once its host gets one (see needsRule).
	const hostCd = (s: Subject) => s.tool === "bash" && !!s.host && onlySetsDir(s.cmd);
	const uncovered = needing.filter((s) => !hostCd(s) || !needing.some((o) => o !== s && !hostCd(o) && o.tool === "bash" && o.host === (s as { host?: string }).host));
	const plan: OfferPlan = { uncovered, options: [] };
	if (parsed && !parsed.ok) return { ...plan, reason: "parts of it can't be checked ahead of time" };
	if (uncovered.length === 0) return { ...plan, reason: "nothing left to remember" };
	if (uncovered.some((s) => s.tool === "bash" && tagsOf(s.cmd, env).has("destructive"))) return { ...plan, reason: "commands that delete are approved one at a time" };
	const hosts = new Set(uncovered.map((s) => (s.tool === "bash" ? s.host : undefined)).filter(Boolean));
	for (const s of uncovered) {
		const once = s.tool === "bash" ? onceOnly(s.cmd, env) : undefined;
		if (once) return { ...plan, reason: `${once}; approved one at a time` };
	}
	for (const where of WHERES) {
		if (where === "project" && (!trusted || hosts.size)) continue;
		for (const what of WHATS) {
			if (what === "trust") {
				// One trust rule covers every uncovered command when they all run read-only on one host.
				const t = hosts.size === 1 ? offer(uncovered[0], "trust", where, env) : {};
				if (t.rule && uncovered.every((s) => matches(t.rule as Rule, s, env))) plan.options.push({ where, what, rules: [t.rule] });
				continue;
			}
			const got = uncovered.map((s) => offer(s, what, where, env));
			if (got.every((g) => g.rule)) plan.options.push({ where, what, rules: got.map((g) => g.rule as Rule) });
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

/** Default WHAT for a WHERE: any args when the call has args past its subcommand, else exact. */
export function defaultWhat(plan: OfferPlan, where: Where): What | undefined {
	const whats = plan.options.filter((o) => o.where === where).map((o) => o.what);
	const hasExtra = plan.uncovered.some((s) => s.tool !== "bash" || positional(s.cmd).length > subcommandPrefix(s.cmd.program, positional(s.cmd)).length || flagsOf(s.cmd).length > 0);
	const pref: What[] = hasExtra ? ["trust", "args", "exact"] : ["trust", "exact", "args"];
	return pref.find((w) => whats.includes(w)) ?? whats[0];
}

/** Does the rule set (plus read-only/cd commands) cover every command of this text? */
export function coversText(text: string, rules: Rule[], cwd: string, env: Env): boolean {
	const parsed = parseCommand(text, cwd, env.home);
	if (!parsed.ok || parsed.commands.length === 0) return false;
	return bashSubjects(parsed).subjects.every((s) => !needsRule(s, rules, env));
}

/** Example calls for the Remember step, split by whether the new rule would cover them. */
export function examples(call: string, rules: Rule[], cwd: string, env: Env, saved: Rule[] = []): { covers: string[]; asks: string[] } {
	const parsed = parseCommand(call, cwd, env.home);
	const main = parsed.commands.filter((c) => !onlySetsDir(c)).map((c) => [c.program, ...c.args].join(" ")).join(" && ") || call;
	const rel = cwd === env.root ? env.root : cwd;
	const tilde = within(rel, env.home) ? `~${rel.slice(env.home.length)}` : rel;
	const all = [...rules, ...saved];
	const out = { covers: [] as string[], asks: [] as string[] };
	for (const t of [main, `cd ${tilde} && ${main}`, `${main} --update`, `${main}; rm -rf src`]) {
		(coversText(t, all, cwd, env) ? out.covers : out.asks).push(t);
	}
	return out;
}
