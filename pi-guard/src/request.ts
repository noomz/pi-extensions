/**
 * SPEC-decidable I.request: a call as one request, split into units. A unit is one pipeline (commands sharing a pipeId)
 * or one simple command, with every alt cwd copy of it; an edit or write is one unit. The guard decides the whole
 * request (V18); units are what a log, and later a card, names.
 */
import { lifetimeWhy } from "./admit.ts";
import type { Call, Prepared } from "./decide.ts";
import { commandGroups, type SimpleCommand } from "./parse.ts";
import type { Subject } from "./rules.ts";

export interface Unit {
	/** The unit's parsed commands, alt copies included, in order. Empty for an edit or write. */
	commands: SimpleCommand[];
	/** What the guard decides for the unit: its commands, or for a plain ssh call the commands it runs on its host. */
	subjects: Subject[];
	cwd: string | null;
	host?: string;
	/** A subject whose command the parse does not list: kept in a unit of its own, never dropped. */
	orphan?: true;
}

export interface Request {
	text: string;
	tool: string;
	units: Unit[];
	/** The directory the call starts in. Each unit's own cwd is resolved from the call's text. */
	cwd: string;
	/** "outlives": some job may run after the call returns (admit.ts lifetimeWhy, the predicate that refuses it). */
	lifetime: "returns" | "outlives";
	parsedOk: boolean;
}

/** Commands in units: alt copies with the command before them, a command sharing a pipeId with its pipeline. */
export function unitsOf(commands: SimpleCommand[]): SimpleCommand[][] {
	const out: SimpleCommand[][] = [];
	for (const g of commandGroups(commands)) {
		const last = out.at(-1);
		const pipe = g[0].pipeId;
		if (last && pipe !== undefined && last[0].pipeId === pipe) last.push(...g);
		else out.push([...g]);
	}
	return out;
}

export function buildRequest(call: Call, prep: Prepared, cwd: string): Request {
	const tool = call.tool;
	const text = tool === "bash" ? String(call.input.command ?? "") : `${tool} ${String(call.input.path ?? "")}`;
	const { parsed } = prep;
	if (!parsed) {
		const units = prep.subjects.map((s): Unit => ({ commands: [], subjects: [s], cwd: null }));
		return { text, tool, units, cwd, lifetime: "returns", parsedOk: prep.unresolved === undefined };
	}
	const groups = unitsOf(parsed.commands);
	const units = groups.map((commands): Unit => ({ commands, subjects: [], cwd: commands[0].cwd }));
	const at = new Map<SimpleCommand, number>();
	groups.forEach((g, i) => {
		for (const c of g) at.set(c, i);
	});
	for (const s of prep.subjects) {
		if (s.tool !== "bash") continue;
		const i = at.get(s.outer ?? s.cmd);
		if (i === undefined) {
			units.push({ commands: [], subjects: [s], cwd: s.cmd.cwd, ...(s.host !== undefined ? { host: s.host } : {}), orphan: true });
			continue;
		}
		units[i].subjects.push(s);
		if (s.host !== undefined && units[i].host === undefined) units[i].host = s.host;
	}
	return { text, tool, units, cwd, lifetime: lifetimeWhy(prep) ? "outlives" : "returns", parsedOk: parsed.ok };
}
