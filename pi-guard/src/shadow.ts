/**
 * SPEC-decidable I.shadow (T13): what the proposed pipeline would have done with a gated call, logged beside what was
 * done. No action is taken and nothing is sent anywhere: the classifier is never called here (V29), so a step that needs
 * it is recorded as an upper bound. Measures are numbers only (I.budget): T14 sets its limits from their distribution.
 */
import fs from "node:fs";
import type { Owed } from "./decide.ts";
import { type Env, tagsOf } from "./effects.ts";
import type { Request } from "./request.ts";

/** What a request can read, write and reach (V17: protection is compared as effective authority, not verdict). */
export interface Authority {
	read: "none" | "box" | "host";
	write: "none" | "box" | "host";
	reach: "none" | "net" | "remote";
}

/** I.budget inputs, measured on the request as submitted. */
export interface Measure {
	units: number;
	/** Expanded commands: every subject, alt cwd copies and commands run on a host included. */
	commands: number;
	/** Most commands in one unit (one pipeline). */
	perPipeline: number;
	/** Bytes a card would show: the request text plus the code files it runs. */
	bytes: number;
	/** Units no saved rule covers and that are not read-only. */
	needs: number;
}

/**
 * The proposed pipeline's route (plan, flowchart): deny, refuse (lifetime), box, run (covered), refuse-undecidable,
 * card (one per needs unit), block (blocked today for a reason the proposal keeps).
 */
export type ProposedRoute = "deny" | "refuse" | "refuse-undecidable" | "block" | "box" | "run" | "card";

export interface ShadowRecord {
	route: ProposedRoute;
	/** Why the proposal differs from what was done; absent when it does not. */
	why?: string[];
	/** looser: the proposal has more authority on some axis than what was done. A bug unless a named box replacement (V17). */
	change: "same" | "tighter" | "looser";
	actual: Authority;
	proposed: Authority;
	measure: Measure;
	/** Cards the proposal would show: one per needs unit (I.card). */
	cards?: number;
	/** I.learn: the same call was approved on a card earlier this session, so the card would offer to keep it. */
	offer?: true;
	/** A code file the request runs could not be sized: unbounded unreadable code (I.budget). */
	codeUnread?: true;
}

export interface ShadowInput {
	req: Request;
	owed: Owed;
	env: Env;
	route: "block" | "auto" | "box" | "wall" | "card";
	outcome: "allow" | "block";
	/** Roots a boxed run could write; empty for a read-only box. */
	boxRoots?: readonly string[];
	/** Roles of the request's units, in order (log.ts unitRecords). */
	roles: readonly ("rule" | "readonly" | "needs")[];
	/** Code files the request runs (script entry points), local paths. */
	codeFiles: readonly string[];
	/** The tool's input, for the bytes an edit or write card shows. */
	input?: Record<string, unknown>;
	/** I.learn: the last card answer this session for the same call (same tool, text, cwd); cancel is no answer (V28). */
	seen?: "approved" | "refused";
	/** Size of a code file in bytes, undefined when it cannot be read. Tests pass fakes. */
	sizeOf?: (p: string) => number | undefined;
}

const LEVEL = { none: 0, box: 1, host: 2, net: 1, remote: 2 } as const;
const NONE: Authority = { read: "none", write: "none", reach: "none" };
const enc = new TextEncoder();
const bytesOf = (s: string) => enc.encode(s).length;

export function fileSize(p: string): number | undefined {
	try {
		const st = fs.statSync(p);
		return st.isFile() ? st.size : undefined;
	} catch {
		return undefined;
	}
}

function textBytes(i: ShadowInput): number {
	if (i.req.tool === "bash") return bytesOf(i.req.text);
	let n = bytesOf(i.req.text);
	for (const v of Object.values(i.input ?? {})) if (typeof v === "string") n += bytesOf(v);
	const edits = i.input?.edits;
	if (Array.isArray(edits)) for (const e of edits) n += bytesOf(JSON.stringify(e) ?? "");
	return n;
}

export function measureOf(i: ShadowInput): { measure: Measure; codeUnread: boolean } {
	const sizeOf = i.sizeOf ?? fileSize;
	let code = 0;
	let codeUnread = false;
	for (const f of new Set(i.codeFiles)) {
		const n = sizeOf(f);
		if (n === undefined) codeUnread = true;
		else code += n;
	}
	const counts = i.req.units.map((u) => Math.max(u.subjects.length, 1));
	return {
		measure: {
			units: i.req.units.length,
			commands: counts.reduce((a, b) => a + b, 0),
			perPipeline: counts.length ? Math.max(...counts) : 0,
			bytes: textBytes(i) + code,
			needs: i.roles.filter((r) => r === "needs").length,
		},
		codeUnread,
	};
}

/** What the request as a whole could read, write and reach on a route. */
export function authorityOf(i: ShadowInput, route: ShadowInput["route"] | ProposedRoute, outcome: "allow" | "block"): Authority {
	if (outcome === "block" || route === "block" || route === "deny" || route === "refuse" || route === "refuse-undecidable") return NONE;
	if (route === "box" || route === "wall") return { read: "box", write: (i.boxRoots?.length ?? 0) > 0 ? "box" : "none", reach: "none" };
	const subjects = i.req.units.flatMap((u) => u.subjects);
	let reach: Authority["reach"] = "none";
	let writes = i.req.tool !== "bash";
	for (const s of subjects) {
		if (s.tool !== "bash") {
			writes = true;
			continue;
		}
		const tags = tagsOf(s.cmd, i.env);
		if (s.host !== undefined || tags.has("remote-exec")) reach = "remote";
		else if (tags.has("net") && reach === "none") reach = "net";
		if (s.host !== undefined || s.cmd.dynamic || !tags.has("readonly")) writes = true;
	}
	return { read: "host", write: writes ? "host" : "none", reach };
}

/** Structural reasons I.budget refuses a request that would be asked; numeric limits are T14's, set from this data. */
function undecidableWhy(i: ShadowInput, codeUnread: boolean): string[] {
	const why: string[] = [];
	if (!i.req.parsedOk) why.push("unparsed");
	const opaque = i.req.units.some((u) => u.subjects.some((s) => s.tool === "bash" && s.host === undefined && tagsOf(s.cmd, i.env).has("remote-exec")));
	if (opaque) why.push("opaque remote");
	if (codeUnread) why.push("unreadable code");
	return why;
}

/** looser when p has more authority than a on any axis: the tripwire the shadow report counts as a bug (V17). */
export function compareAuthority(a: Authority, p: Authority): "same" | "tighter" | "looser" {
	const axes = ["read", "write", "reach"] as const;
	if (axes.some((k) => LEVEL[p[k]] > LEVEL[a[k]])) return "looser";
	if (axes.some((k) => LEVEL[p[k]] < LEVEL[a[k]])) return "tighter";
	return "same";
}

/**
 * The proposed pipeline, in the plan's order: owed denial, lifetime, then the route taken today with T14 (structural
 * refuse-undecidable), T15 (one card per needs unit) and T16 (a past refusal turns a card-free allow into a card; a
 * past approval makes the card offer to keep it). Nothing here turns a block, a card or a box into a run.
 */
export function shadowOf(i: ShadowInput): ShadowRecord {
	const { measure, codeUnread } = measureOf(i);
	const actual = authorityOf(i, i.route, i.outcome);
	const why: string[] = [];
	let route: ProposedRoute;
	if (i.owed.denied) route = "deny";
	else if (!i.owed.lifetimeOk) route = "refuse";
	else if (i.route === "card") {
		// Whatever the answer: a refused card is the population I.budget and the plan's first success measure count.
		const u = undecidableWhy(i, codeUnread);
		route = u.length ? "refuse-undecidable" : "card";
		why.push(...u);
	} else if (i.route === "block" || i.outcome === "block") route = "block";
	else if (i.route === "box" || i.route === "wall") route = "box";
	else {
		route = i.seen === "refused" ? "card" : "run";
		if (route === "card") why.push("refused before");
	}
	// A proposed card is answered as today's was; a card that replaces a run is at most what the run had.
	const proposed = route === "card" || route === "run" ? actual : authorityOf(i, route, "allow");
	const change = route === "card" && i.route === "auto" ? "tighter" : compareAuthority(actual, proposed);
	return {
		route,
		...(why.length ? { why } : {}),
		change,
		actual,
		proposed,
		measure,
		...(route === "card" ? { cards: Math.max(measure.needs, 1) } : {}),
		...(route === "card" && i.route === "card" && i.seen === "approved" ? { offer: true as const } : {}),
		...(codeUnread ? { codeUnread: true as const } : {}),
	};
}
