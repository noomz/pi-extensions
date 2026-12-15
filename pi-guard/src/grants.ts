/**
 * SPEC-decidable I.grant, V20: a kept answer means what was shown. An exact grant records one bash invocation
 * losslessly (argv in order with flag values, redirects with their semantics, assignments, cwd, host) and sits beside
 * the closed Rule it was saved with (SPEC.md V14: rules.ts stays as it is). A grant only ever narrows its rule:
 * allowCovers(r, s) = matches(r, s) and keptExactly(r, s).
 */
import { type Env, flagsOf } from "./effects.ts";
import { DYN, type Redirect } from "./parse.ts";
import { matches, type Rule, type Subject } from "./rules.ts";

export interface ExactGrant {
	program: string;
	argv0: string;
	args: string[];
	redirects: { op: string; fd?: string; target: string }[];
	assigns: string[];
	cwd: string;
	host?: string;
}

/** Why s cannot be kept exactly, or undefined when grantFor(s) represents it. */
export function unrepresentable(s: Subject): string | undefined {
	if (s.tool !== "bash") return "not a bash command";
	const c = s.cmd;
	if (c.dynamic || c.args.includes(DYN)) return "it has unresolved words";
	if (c.via.length) return `it runs through ${c.via.join(", ")}`;
	if (c.cwd === null) return "it runs in an unknown directory";
	if (c.mayRepeat) return "it may run more than once in a loop";
	if (c.envSet.length) return "an earlier statement sets its environment";
	if (c.redirects.some((r) => r.target === null || r.body !== undefined)) return "a redirect has no fixed target";
	return undefined;
}

export function grantFor(s: Subject): ExactGrant | undefined {
	if (s.tool !== "bash" || unrepresentable(s) !== undefined) return undefined;
	const c = s.cmd;
	return {
		program: c.program,
		argv0: c.argv0,
		args: [...c.args],
		redirects: c.redirects.map(redirectOf),
		assigns: [...c.assigns],
		cwd: c.cwd as string,
		...(s.host !== undefined ? { host: s.host } : {}),
	};
}

const redirectOf = (r: Redirect) => ({ op: r.op, ...(r.fd !== undefined ? { fd: r.fd } : {}), target: r.target as string });
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** s is exactly the invocation g records. */
export function grantCovers(g: ExactGrant, s: Subject): boolean {
	const now = grantFor(s);
	return now !== undefined && same(canon(now), canon(g));
}

const canon = (g: ExactGrant): ExactGrant => ({
	program: g.program,
	argv0: g.argv0,
	args: g.args,
	redirects: g.redirects.map((r) => ({ op: r.op, ...(r.fd !== undefined ? { fd: r.fd } : {}), target: r.target })),
	assigns: g.assigns,
	cwd: g.cwd,
	...(g.host !== undefined ? { host: g.host } : {}),
});

/** s has what an exact rule saved before grants never saw: a flag =value, or an assignment or export reaching it. */
export function legacyUnseen(s: Subject): boolean {
	if (s.tool !== "bash") return false;
	const c = s.cmd;
	return c.assigns.length > 0 || c.envSet.length > 0 || c.args.some((a) => a.startsWith("-") && a.includes("="));
}

/** An allow rule that takes no further arguments: what the card calls "exact". */
export const isExactRule = (r: Rule) => r.effect === "allow" && r.tool !== "edit" && r.tool !== "write" && !r.readonly && !r.extraArgs;

const grants = new WeakMap<Rule, ExactGrant>();

/** Keep g beside r: from now on r covers only g's invocation. */
export function bindGrant(r: Rule, g: ExactGrant): void {
	grants.set(r, g);
}

export const grantOf = (r: Rule): ExactGrant | undefined => grants.get(r);

/**
 * Does the exact rule r keep s exactly? With a grant: s is its invocation. Without one (saved before grants, owner
 * decisions 2026-12-15): s's flags are the rule's saved flags as a set, none carries a =value, and no assignment or
 * earlier export reaches its environment (NODE_OPTIONS=... npm test), all of which the rule never saw.
 * Rules that take further arguments are not exact and pass.
 */
export function keptExactly(r: Rule, s: Subject): boolean {
	if (!isExactRule(r) || s.tool !== "bash") return true;
	const g = grantOf(r);
	if (g) return grantCovers(g, s);
	const flags = flagsOf(s.cmd);
	const saved = r.flags?.allow ?? [];
	if (legacyUnseen(s)) return false;
	return flags.every((f) => saved.includes(f)) && saved.every((f) => flags.includes(f));
}

/** The allow-rule coverage every caller uses: the closed rule language, narrowed to what was shown. */
export function allowCovers(r: Rule, s: Subject, env: Env): boolean {
	return r.effect === "allow" && matches(r, s, env) && keptExactly(r, s);
}

/** A saved grant from disk, or undefined when it is not one (the caller rejects its rule: fail closed). */
export function parseGrant(o: unknown): ExactGrant | undefined {
	if (!o || typeof o !== "object") return undefined;
	const g = o as Record<string, unknown>;
	const str = (v: unknown): v is string => typeof v === "string";
	const strs = (v: unknown): v is string[] => Array.isArray(v) && v.every(str);
	if (!str(g.program) || !str(g.argv0) || !strs(g.args) || !strs(g.assigns) || !str(g.cwd) || (g.host !== undefined && !str(g.host))) return undefined;
	if (g.args.includes(DYN)) return undefined;
	if (!Array.isArray(g.redirects)) return undefined;
	const redirects: ExactGrant["redirects"] = [];
	for (const r of g.redirects) {
		if (!r || typeof r !== "object") return undefined;
		const x = r as Record<string, unknown>;
		if (!str(x.op) || !str(x.target) || (x.fd !== undefined && !str(x.fd))) return undefined;
		redirects.push({ op: x.op, ...(x.fd !== undefined ? { fd: x.fd } : {}), target: x.target });
	}
	return { program: g.program, argv0: g.argv0, args: [...g.args], redirects, assigns: [...g.assigns], cwd: g.cwd, ...(g.host !== undefined ? { host: g.host } : {}) };
}
