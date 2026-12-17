/**
 * SPEC-boundary V35 (T21 stage), SPEC-decidable B29: pi's grep, find and ls follow the hidden list.
 *
 * A path is hidden from the readers when, as spelled or as the file system resolves it, it is at or under a fixed hidden
 * entry (rule 1, fixedHidden), at or under a configured credential path (rule 2, configuredHidden), or isSecretPath holds
 * (rule 3). A reader whose root is hidden is refused, and grep is refused above a fixed entry, since pi's own process would
 * read it (pi runs rg --hidden). Otherwise the reader runs and its result loses every line that names a hidden path before
 * the model sees it, as a boxed rg could not read those files (owner decision A, 2026-12-17).
 */
import fs from "node:fs";
import path from "node:path";
import { type Env, isSecretPath, physical, within } from "./effects.ts";
import { resolveToolPath } from "./parse.ts";

export type ReaderTool = "grep" | "find" | "ls";
export const READER_TOOLS: ReadonlySet<string> = new Set<ReaderTool>(["grep", "find", "ls"]);
/** Relative to home: pi's skill folder, readable by the reader tools although ~/.pi is hidden (design note, "Reads"). */
export const READABLE_SKILLS = ".pi/agent/skills";

export interface HiddenLists {
	/** Rule 1: fixedHidden. */
	fixed: readonly string[];
	/** Rule 2: configuredHidden. */
	configured: readonly string[];
}

const foldCase = process.platform === "darwin";
const uniq = (xs: string[]) => [...new Set(xs)];

/** p as spelled and as the file system resolves it. */
function spellings(p: string): string[] {
	const real = physical(p);
	return real && real !== p ? [p, real] : [p];
}

/** The folder a reader tool searches or lists, resolved as pi's read tool resolves its path. */
export function readerRoot(input: Record<string, unknown>, cwd: string, home: string): string | undefined {
	const raw = typeof input.path === "string" && input.path ? input.path : ".";
	return resolveToolPath(raw, cwd, home) ?? undefined;
}

/** Both spellings of p are at or under pi's skill folder: the hidden entries that hold that folder do not apply. */
function inSkills(ps: string[], env: Env): boolean {
	const skills = spellings(path.join(env.home, READABLE_SKILLS));
	return ps.every((p) => skills.some((k) => within(p, k)));
}

/** The rule 1 or rule 2 entry p is at or under, or undefined. */
function hiddenEntry(ps: string[], lists: HiddenLists, env: Env): string | undefined {
	const skills = inSkills(ps, env) ? spellings(path.join(env.home, READABLE_SKILLS)) : [];
	for (const e of [...lists.fixed, ...lists.configured]) {
		if (skills.some((k) => within(k, e))) continue;
		if (ps.some((p) => within(p, e))) return e;
	}
	return undefined;
}

/** Rules 1 to 3, on the spelled and the real path. */
export function readerHidden(p: string, lists: HiddenLists, env: Env): boolean {
	const ps = spellings(p);
	return hiddenEntry(ps, lists, env) !== undefined || ps.some((s) => isSecretPath(s, env, foldCase));
}

/** p with home written as ~. */
function shown(p: string, env: Env): string {
	for (const h of spellings(env.home)) if (within(p, h)) return `~${p.slice(h.length)}`;
	return p;
}

/** The refusal text for a reader of root, or undefined when it may run. */
export function readerRefusal(tool: ReaderTool, root: string, lists: HiddenLists, env: Env): string | undefined {
	const ps = spellings(root);
	const entry = hiddenEntry(ps, lists, env);
	if (entry !== undefined) return `■ refused by pi-guard: ${tool} ${shown(root, env)} is at or under ${shown(entry, env)}, which pi-guard keeps hidden from every tool. Use a folder outside it.`;
	if (ps.some((s) => isSecretPath(s, env, foldCase))) return `■ refused by pi-guard: ${tool} ${shown(root, env)} is a secret file, which pi-guard keeps hidden from every tool.`;
	// Rule 2 entries never refuse from above: a credential env var can point into the project. Their lines are filtered.
	if (tool === "grep") {
		const above = lists.fixed.find((e) => ps.some((s) => within(e, s)));
		if (above !== undefined) return `■ refused by pi-guard: grep of ${shown(root, env)} would search ${shown(above, env)}, which pi-guard keeps hidden from every tool. Search a narrower folder.`;
	}
	return undefined;
}

/** A grep root that is a file: pi then names it by its basename, so a line's path resolves next to it. */
function rootIsFile(root: string): boolean {
	return fs.statSync(root, { throwIfNoEntry: false })?.isFile() ?? false;
}

const GREP_SEP = /:\d+: |-\d+- /g;

/** Every path one grep line may name: <rel>:<n>: <text> or <rel>-<n>- <text>, at each place a separator can stand. */
function lineReadings(line: string, root: string, file: boolean): string[] {
	const base = file ? path.dirname(root) : root;
	const out: string[] = [];
	GREP_SEP.lastIndex = 0;
	for (let m = GREP_SEP.exec(line); m; m = GREP_SEP.exec(line)) {
		if (m.index > 0) out.push(path.resolve(base, line.slice(0, m.index)));
		GREP_SEP.lastIndex = m.index + 1;
	}
	return out;
}

/** Absolute paths named by grep output lines, every reading of each line. */
export function grepHits(text: string, root: string): string[] {
	const file = rootIsFile(root);
	return uniq(text.split("\n").flatMap((l) => lineReadings(l, root, file)));
}

/** The result without its lines from hidden files, and one line saying how many it left out. */
export function filterReaderOutput(tool: "grep" | "find", text: string, root: string, lists: HiddenLists, env: Env): { text: string; dropped: number } {
	const lines = text.split("\n");
	const trailing = lines.length > 1 && lines.at(-1) === "";
	if (trailing) lines.pop();
	const file = tool === "grep" && rootIsFile(root);
	const hidden = (line: string): boolean => {
		if (tool === "grep") return lineReadings(line, root, file).some((p) => readerHidden(p, lists, env));
		const rel = line.replace(/\/+$/, "");
		return rel.trim() !== "" && readerHidden(path.resolve(root, rel), lists, env);
	};
	const kept = lines.filter((l) => !hidden(l));
	const dropped = lines.length - kept.length;
	if (dropped === 0) return { text, dropped };
	const unit = tool === "grep" ? (dropped === 1 ? "line" : "lines") : dropped === 1 ? "path" : "paths";
	return { text: `${[...kept, `[pi-guard left out ${dropped} ${unit} from hidden files]`].join("\n")}${trailing ? "\n" : ""}`, dropped };
}