/**
 * Feedback F2, F4 (2026-12-16): what a call that hit a wall leaves behind, so a related later call gets a plain card
 * instead of the same wall. The exact command keeps its wall card (state.needsOutside); these keys only ever add a
 * question, never a grant.
 * - units: each pipeline of the walled call (an agent re-runs the failing part alone).
 * - programs: a program the kernel refused a connect, a write outside the roots, or a setuid exec: what it does
 *   every run (tart writes ~/.tart, herdr dials its socket). Shells and interpreters run anything, so never.
 * A call whose walls are all reads (hidden files) leaves nothing: a broader match would only offer secrets more often.
 */
import path from "node:path";
import { within } from "../effects.ts";
import type { SimpleCommand } from "../parse.ts";
import { unitsOf } from "../request.ts";
import type { Denial, Wall } from "./types.ts";

/** Programs that run whatever they are given: never keyed. */
const GENERIC = /^(?:(?:ba|z|da|k|fi)?sh|env|xargs|sudo|time|nice|timeout|nohup|exec|command|(?:python|node|bun|deno|ruby|perl|php|lua)[\d.]*)$/;

/** A unit as data: each command's cwd, argv and redirects, a literal heredoc's body included. Undefined when a redirect's input is unknown (an expanding heredoc): two such units may differ. */
export function unitKey(commands: SimpleCommand[]): string | undefined {
	const own = commands.filter((c) => !c.alt);
	if (own.some((c) => c.redirects.some((r) => r.target === null && r.body === undefined))) return undefined;
	return JSON.stringify(own.map((c) => [c.cwd, c.argv0, c.args, c.redirects.map((r) => [r.fd, r.op, r.target, r.body])]));
}

export function unitKeys(commands: SimpleCommand[]): string[] {
	return [...new Set(unitsOf(commands).flatMap((u) => unitKey(u) ?? []))];
}

export function relatedKeys(walls: Wall[], commands: SimpleCommand[], denials: Denial[], start: number, end: number, roots: string[]): { units: string[]; programs: string[] } {
	if (!walls.some((w) => !(w.kind === "path" && w.op === "read"))) return { units: [], programs: [] };
	const own = new Set(commands.map((c) => c.program));
	const refused = denials
		.filter((d) => d.time !== undefined && d.time >= start && d.time <= end)
		.filter((d) => d.op === "network-outbound" || (d.op.startsWith("file-write") && !d.path.startsWith("/dev/") && !roots.some((r) => within(d.path, r))))
		.map((d) => d.process);
	const execs = walls.flatMap((w) => (w.kind === "other" && w.by ? [w.by] : []));
	const programs = [...new Set([...refused, ...execs].map((p) => path.basename(p)))].filter((p) => own.has(p) && !GENERIC.test(p));
	return { units: unitKeys(commands), programs };
}
