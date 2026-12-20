/**
 * SPEC-boundary V35 (T21 stage), SPEC-decidable B29: pi's grep, find and ls follow the hidden list.
 *
 * A path is hidden from the readers when, as spelled or as the file system resolves it, it is at or under a fixed hidden
 * entry (rule 1, fixedHidden), at or under a configured credential path (rule 2, configuredHidden), or isSecretPath holds
 * (rule 3). A reader whose root is hidden is refused, and grep is refused above a fixed entry or a configured credential
 * dir (Codex review 2, C6), since pi's own process would
 * read it (pi runs rg --hidden). Otherwise the reader runs and its result loses every line that names a hidden path before
 * the model sees it, as a boxed rg could not read those files (owner decision A, 2026-12-17).
 */
import fs from "node:fs";
import path from "node:path";
import { configuredHiddenDirs } from "./box/policy.ts";
import { type Env, isSecretPath, physical, SECRET_BASENAME, volumeAlias, withPathCache, within } from "./effects.ts";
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
	/** The rule 2 entries that are dirs (configuredHiddenDirs): grep is refused at or above them. Read from env when absent. */
	configuredDirs?: readonly string[];
}

const foldCase = process.platform === "darwin";
const uniq = (xs: string[]) => [...new Set(xs)];

/** p as spelled and as the file system resolves it. */
function spellings(p: string): string[] {
	let real: string | null;
	try {
		real = physical(p);
	} catch {
		return [p];
	}
	return real && real !== p ? [p, real] : [p];
}

/** The folder a reader tool searches or lists, resolved as pi's read tool resolves its path. */
export function readerRoot(input: Record<string, unknown>, cwd: string, home: string): string | undefined {
	const raw = typeof input.path === "string" && input.path ? input.path : ".";
	return resolveToolPath(raw, cwd, home) ?? undefined;
}

/** What one reader call has resolved already (review F13): home, ~/.pi and the root once, each path and line once. */
interface Scope {
	lists: HiddenLists;
	env: Env;
	homes: string[];
	/** The ~/.pi entry in each spelling: only it spares pi's skill folder. */
	pi: string[];
	hidden: Map<string, boolean>;
}

function scopeOf(lists: HiddenLists, env: Env): Scope {
	const homes = spellings(env.home);
	const pi = uniq([...homes.map((h) => path.join(h, ".pi")), ...spellings(path.join(env.home, ".pi"))]);
	return { lists, env, homes, pi, hidden: new Map() };
}

/**
 * The rule 1 or rule 2 entry p is at or under, or undefined. pi's skill folder is readable although ~/.pi is hidden:
 * when the path as given is under <~/.pi>/agent/skills, each spelling at or under it, read literally, is spared the ~/.pi
 * entry and no other. So a skill folder
 * that is itself a link into ~/.pi/agent/sessions spares nothing (review F6), and one that links to a repo needs no
 * sparing.
 */
function hiddenEntry(ps: string[], s: Scope): string | undefined {
	const under = (p: string, e: string) => within(p, path.join(e, READABLE_SKILLS.slice(".pi/".length)));
	// Codex review 2, C2: paths and entries compare with a /System/Volumes/Data spelling read as the plain one.
	const qs = ps.map(volumeAlias);
	const pi = s.pi.map(volumeAlias);
	// Only a path given under the skill folder is spared: a link to it from elsewhere is refused by its real path.
	const spared = pi.some((e) => under(qs[0], e));
	for (const e of [...s.lists.fixed, ...s.lists.configured]) {
		const k = volumeAlias(e);
		for (const p of qs) {
			if (!within(p, k)) continue;
			if (spared && pi.includes(k) && under(p, k)) continue;
			return e;
		}
	}
	return undefined;
}

/** Rules 1 to 3 on the spelled and the real path, once per path and call. A path that cannot be checked is hidden. */
function hiddenIn(p: string, s: Scope): boolean {
	let v = s.hidden.get(p);
	if (v === undefined) {
		try {
			const ps = spellings(p);
			v = hiddenEntry(ps, s) !== undefined || ps.some((x) => isSecretPath(x, s.env, foldCase));
		} catch {
			v = true;
		}
		s.hidden.set(p, v);
	}
	return v;
}

/** Rules 1 to 3, on the spelled and the real path. */
export function readerHidden(p: string, lists: HiddenLists, env: Env): boolean {
	return hiddenIn(p, scopeOf(lists, env));
}

/** p with home written as ~. */
function shown(p: string, s: Scope): string {
	for (const h of s.homes) if (within(p, h)) return `~${p.slice(h.length)}`;
	return p;
}

/** Gemini review G1: a reader whose path pi-guard cannot resolve (a file:// URL with a host) is refused, never read against cwd. */
export function unresolvedRefusal(tool: ReaderTool | "read", raw: string): string {
	return `■ refused by pi-guard: ${tool} ${raw.slice(0, 200)} could not be checked against the paths pi-guard keeps hidden.`;
}

/**
 * SPEC-boundary V35, V37 (T22): the refusal text for pi's read tool on p, or undefined. Only the never-read list (rules 1
 * and 2, pi's skill folder spared): a project secret-named file is not on it (I.never), so its read only marks the session.
 */
export function readRefusal(p: string, lists: HiddenLists, env: Env): string | undefined {
	try {
		const s = scopeOf(lists, env);
		const entry = hiddenEntry(spellings(p), s);
		return entry === undefined ? undefined : `■ refused by pi-guard: read ${shown(p, s)} is at or under ${shown(entry, s)}, on pi-guard's never-read list: no tool reads it.`;
	} catch {
		return `■ refused by pi-guard: read ${p.slice(0, 200)} could not be checked against pi-guard's never-read list.`;
	}
}

/** The refusal text for a reader of root, or undefined when it may run. A root that cannot be checked is refused. */
export function readerRefusal(tool: ReaderTool, root: string, lists: HiddenLists, env: Env): string | undefined {
	try {
		const s = scopeOf(lists, env);
		const ps = spellings(root);
		const entry = hiddenEntry(ps, s);
		if (entry !== undefined) return `■ refused by pi-guard: ${tool} ${shown(root, s)} is at or under ${shown(entry, s)}, on pi-guard's never-read list, which pi-guard keeps hidden from every tool. Use a folder outside it.`;
		if (ps.some((x) => isSecretPath(x, env, foldCase))) return `■ refused by pi-guard: ${tool} ${shown(root, s)} is a secret file, which pi-guard keeps hidden from every tool.`;
		// A configured credential file never refuses from above: a credential env var can point into the project, and its
		// lines are filtered. A configured credential dir does (Codex review 2, C6): pi's own search would read its tree.
		if (tool === "grep") {
			const dirs = lists.configuredDirs ?? configuredHiddenDirs(env);
			const above = [...lists.fixed, ...dirs].find((e) => ps.some((x) => within(volumeAlias(e), volumeAlias(x))));
			if (above !== undefined) return `■ refused by pi-guard: grep of ${shown(root, s)} would search ${shown(above, s)}, which pi-guard keeps hidden from every tool. Search a narrower folder.`;
		}
		return undefined;
	} catch {
		return `■ refused by pi-guard: ${tool} ${root.slice(0, 200)} could not be checked against the paths pi-guard keeps hidden.`;
	}
}

/** A grep root that is a file: pi then names it by its basename, so a line's path resolves next to it. Unknown on error. */
function rootKind(root: string): "file" | "dir" | "unknown" {
	try {
		const st = fs.statSync(root, { throwIfNoEntry: false });
		return st === undefined ? "unknown" : st.isFile() ? "file" : "dir";
	} catch {
		return "unknown";
	}
}

/** The folders a grep line's path is relative to: the root, or the folder of a file root, or both when unknown. */
function grepBases(root: string): string[] {
	const kind = rootKind(root);
	return kind === "file" ? [path.dirname(root)] : kind === "dir" ? [root] : [root, path.dirname(root)];
}

const GREP_SEP = /:\d+: |-\d+- /g;
const HAS_GREP_SEP = /:\d+: |-\d+- /;
/**
 * Codex review 2, C12: the most path readings one grep line may have. A line with more cannot be read cheaply and is
 * dropped from the result, as one that cannot be checked.
 */
const MAX_READINGS = 8;

/** Every path text one grep line may start with: <rel>:<n>: <text> or <rel>-<n>- <text>, at each place a separator can stand. */
function lineRels(line: string): { rels: string[]; shaped: boolean } {
	const rels: string[] = [];
	let shaped = false;
	GREP_SEP.lastIndex = 0;
	for (let m = GREP_SEP.exec(line); m; m = GREP_SEP.exec(line)) {
		shaped = true;
		if (m.index > 0) rels.push(line.slice(0, m.index));
		GREP_SEP.lastIndex = m.index + 1;
	}
	return { rels, shaped };
}

/** Absolute paths named by grep output lines, every reading of each line. */
export function grepHits(text: string, root: string): string[] {
	const bases = grepBases(root);
	const out = new Set<string>();
	for (const line of new Set(text.split("\n"))) for (const rel of lineRels(line).rels) for (const b of bases) out.add(path.resolve(b, rel));
	return [...out];
}

/** pi's own text for a search that matched nothing (grep.js, find.js). */
export const NO_MATCH = { grep: "No matches found", find: "No files found matching pattern" } as const;

/**
 * How pi's grep may have lost a path when it printed it (review F4). formatPath names a file by its basename when its path
 * under the root starts with ".." (a folder such as "..vault"), and writes every backslash as a slash.
 */
interface GrepView {
	bases: string[];
	/** The bases as spelled and as resolved (Gemini review G4: a root under /var, an entry under /private/var). */
	spelled: string[];
	/** The root holds an entry whose name starts with "..": a line with no slash may name a file anywhere below it. */
	bareAmbiguous: boolean;
	/** Hidden entries under the root whose names hold a backslash, as pi would print them. */
	slashed: string[];
}

/**
 * x relative to base b when x is strictly inside b, else undefined. Gemini review 2, G2-2: a name inside b may start with
 * ".." (a folder "..vault"), and either may be spelled through /System/Volumes/Data.
 */
function relUnder(b: string, x: string): string | undefined {
	const rel = path.relative(volumeAlias(b), volumeAlias(x));
	return rel && rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel) ? rel : undefined;
}

function grepView(root: string, s: Scope): GrepView {
	const kind = rootKind(root);
	const bases = grepBases(root);
	let bareAmbiguous = kind !== "file";
	if (kind === "dir") {
		try {
			bareAmbiguous = fs.readdirSync(root).some((n) => n.startsWith(".."));
		} catch {
			bareAmbiguous = true;
		}
	}
	const spelled = uniq(bases.flatMap(spellings));
	const slashed: string[] = [];
	for (const e of [...s.lists.fixed, ...s.lists.configured]) {
		if (!e.includes("\\")) continue;
		for (const b of spelled) {
			for (const x of spellings(e)) {
				const rel = relUnder(b, x);
				if (rel !== undefined) slashed.push(path.join(b, rel.replace(/\\/g, "/")));
			}
		}
	}
	return { bases, spelled, bareAmbiguous, slashed: uniq(slashed) };
}

/** A path text from a grep line names a hidden file in some reading. */
function relHidden(rel: string, v: GrepView, s: Scope): boolean {
	if (v.bareAmbiguous && !rel.includes("/")) return true;
	const parts = rel.split("/");
	// Each slash may have been a backslash in the file's own name: test every such name against the secret names.
	for (let k = 0; k < parts.length - 1; k++) {
		const name = parts.slice(k).join("\\");
		if (SECRET_BASENAME.some((re) => re.test(foldCase ? name.toLowerCase() : name))) return true;
	}
	for (const b of v.spelled) {
		const p = path.resolve(b, rel);
		if (v.slashed.some((e) => within(p, e)) || hiddenIn(p, s)) return true;
	}
	return false;
}

/** pi's byte cap and grep line cap as its notices print them (truncate.js: formatSize(DEFAULT_MAX_BYTES), GREP_MAX_LINE_LENGTH). */
const PI_BYTES = "50.0KB";
const PI_LINE_CHARS = 500;

/**
 * Gemini review G3: text is exactly the notice pi puts after its results (grep.js, find.js in pi 1.5.2 and 1.10.0): its
 * limit, byte cap and long-line parts, in that order, joined by ". ". Anything else, or text with a grep separator in
 * it, is part of a file name.
 */
export function isPiNotice(tool: "grep" | "find", text: string): boolean {
	if (HAS_GREP_SEP.test(text)) return false;
	const m = /^([1-9]\d*) (?:matches|results) limit reached/.exec(text);
	const n = m ? Number(m[1]) : 0;
	const more = `Use limit=${n * 2} for more, or refine pattern`;
	const limit = !m || String(n) !== m[1] ? [] : tool === "grep" ? [`${n} matches limit reached. ${more}`] : [`${n} results limit reached`, `${n} results limit reached. ${more}`];
	const long = tool === "grep" ? [`Some lines truncated to ${PI_LINE_CHARS} chars. Use read tool to see full lines`] : [];
	for (const a of ["", ...limit]) for (const b of ["", `${PI_BYTES} limit reached`]) for (const c of ["", ...long]) {
		const parts = [a, b, c].filter((x) => x !== "");
		if (parts.length > 0 && parts.join(". ") === text) return true;
	}
	return false;
}

/**
 * Codex review 2, C3: whether a result line can be a piece of a fixed or configured hidden name that holds a newline,
 * printed relative to one of bases (as written, with backslashes as slashes, or as its basename): a line of the name
 * before its last newline, or a line that starts with the part after it, followed by nothing, a "/" or a grep separator.
 */
function newlineFragments(basesOf: () => string[], s: Scope): (line: string) => boolean {
	const named = [...s.lists.fixed, ...s.lists.configured].filter((e) => e.includes("\n"));
	if (named.length === 0) return () => false;
	const bases = basesOf();
	const whole = new Set<string>();
	const heads = new Set<string>();
	for (const e of named) {
		for (const b of bases) {
			for (const x of spellings(e)) {
				const rel = relUnder(b, x);
				if (rel === undefined) continue;
				for (const r of new Set([rel, rel.replace(/\\/g, "/"), path.basename(rel)])) {
					const parts = r.split("\n");
					for (const part of parts.slice(0, -1)) whole.add(part);
					heads.add(parts.at(-1) as string);
				}
			}
		}
	}
	if (whole.size === 0) return () => false;
	return (line) => whole.has(line) || [...heads].some((h) => line.startsWith(h) && /^(?:$|\/|[:-]\d+[:-] )/.test(line.slice(h.length)));
}

/** How many lines back a line is joined to the dropped lines before it (a name with more newlines than this is cut). */
const JOIN_LINES = 64;

const exists = (p: string) => {
	try {
		return fs.lstatSync(p, { throwIfNoEntry: false }) !== undefined;
	} catch {
		return false;
	}
};

/**
 * The result without its lines from hidden files. When no result line is left, pi's own no-match text, so a search that
 * matched only hidden files reads as one that matched nothing (owner decision A as amended, review F5). pi's notice
 * block after the results is kept when results are.
 *
 * A grep line that has no <rel>:<n>: shape among lines that have it is part of a file name with a newline in it: it goes,
 * and so does the line after it, whose path is only the tail of that name.
 */
export function filterReaderOutput(tool: "grep" | "find", text: string, root: string, lists: HiddenLists, env: Env): { text: string; dropped: number } {
	if (text === NO_MATCH[tool]) return { text, dropped: 0 };
	return withPathCache(() => filterLines(tool, text, root, lists, env));
}

function filterLines(tool: "grep" | "find", text: string, root: string, lists: HiddenLists, env: Env): { text: string; dropped: number } {
	const s = scopeOf(lists, env);
	const candidate = /\n\n\[([^\n]*)\]\n?$/.exec(text);
	const notice = candidate && isPiNotice(tool, candidate[1]) ? candidate : null;
	const body = notice ? text.slice(0, notice.index) : text;
	const lines = body.split("\n");
	const trailing = !notice && lines.length > 1 && lines.at(-1) === "";
	if (trailing) lines.pop();
	const keep: boolean[] = [];
	let bases = [root];
	let ownRels = (i: number): string[] => [lines[i].replace(/\/+$/, "")];
	/** null: too many readings to check (C12), read as joined. */
	let joinRels = (text: string, _from: number): string[] | null => [text.replace(/\/+$/, "")];
	if (tool === "grep") {
		const v = grepView(root, s);
		bases = v.bases;
		const read = lines.map(lineRels);
		ownRels = (i) => read[i].rels;
		joinRels = (text, from) => {
			const rels = lineRels(text).rels.filter((r) => r.length >= from);
			return rels.length > MAX_READINGS ? null : rels;
		};
		const anyShaped = read.some((r) => r.shaped);
		const verdict = new Map<string, boolean>();
		let tail = false;
		for (const [i, line] of lines.entries()) {
			const { rels, shaped } = read[i];
			if (anyShaped && !shaped) {
				keep.push(false);
				tail = true;
				continue;
			}
			let hidden = verdict.get(line);
			if (hidden === undefined) {
				hidden = shaped && (rels.length === 0 || rels.length > MAX_READINGS || rels.some((r) => relHidden(r, v, s)));
				verdict.set(line, hidden);
			}
			keep.push(!hidden && !tail);
			tail = false;
		}
	} else {
		for (const line of lines) {
			const rel = line.replace(/\/+$/, "");
			keep.push(rel.trim() === "" || !hiddenIn(path.resolve(root, rel), s));
		}
	}
	// Codex review 2, C3: a hidden name with a newline in it prints as lines that may each look like a whole result.
	const frags = newlineFragments(() => (tool === "grep" ? grepView(root, s).spelled : spellings(root)), s);
	for (let i = 0; i < lines.length; i++) if (keep[i] && frags(lines[i])) keep[i] = false;
	// A name with a newline in it spans lines, and a separator before its newline hides that from the shape test: a line
	// after dropped lines may be the rest of a hidden name. It stays only when its own path exists and no path that
	// joins it to those lines does (so a visible file named like the rest of a hidden name does not let it through).
	const found = (rel: string) => bases.some((b) => exists(path.resolve(b, rel)));
	let chain = -1;
	for (let i = 0; i < lines.length; i++) {
		if (tool === "find" && lines[i].trim() === "") continue;
		if (!keep[i]) {
			if (chain < 0) chain = i;
			continue;
		}
		if (chain >= 0) {
			let joined = false;
			for (let j = Math.max(chain, i - JOIN_LINES); j < i && !joined; j++) {
				const t = lines.slice(j, i + 1).join("\n");
				const rels = joinRels(t, t.length - lines[i].length);
				joined = rels === null || rels.some(found);
			}
			if (joined || !ownRels(i).some(found)) {
				keep[i] = false;
				continue;
			}
		}
		chain = -1;
	}
	const kept = lines.filter((_, i) => keep[i]);
	const dropped = lines.length - kept.length;
	if (dropped === 0) return { text, dropped };
	if (!kept.some((l) => l.trim() !== "")) return { text: NO_MATCH[tool], dropped };
	return { text: `${kept.join("\n")}${trailing ? "\n" : ""}${notice ? notice[0] : ""}`, dropped };
}