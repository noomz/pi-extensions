/**
 * Spec §13, §14: which sandbox walls may become a wall card and a box-write grant. A wall qualifies only when it is a
 * write or create of a code-bearing file or git control path inside a root, the policy really denies it, it is no
 * secret or guard path, and the kernel recorded the attempt. Grants are exact paths.
 */
import path from "node:path";
import { gitControlPaths, gitPaths, protectedRel } from "../code-bearing.ts";
import type { Boundary } from "../boundary.ts";
import { type Env, foldName, isGuardPath, isSecretPath, isSystemPath, physical, spellings, within } from "../effects.ts";
import { configuredHidden, containsNever, EXEC_DIRS, neverListEntry, personOnly } from "./policy.ts";
import { type SocketAsk, socketAsk, socketKey } from "./sockets.ts";
import type { WallRecord } from "./state.ts";
import type { BoxPolicy, Denial, DenialRecord, Wall } from "./types.ts";

export interface WallTarget {
	kind: string;
	path: string;
	op: "write" | "create";
}

const atOrUnder = (p: string, dir: string) => p === dir || within(p, dir);

/** The kind a wall answer is counted under: ".git/hooks", ".git/config", or the lowercase basename. */
export function pathKind(p: string, root: string): string {
	const g = gitPaths(root);
	if (g) {
		const [gitDir, commonDir, hooks] = g;
		if ([hooks, physical(hooks)].some((h) => h && atOrUnder(p, h))) return ".git/hooks";
		if ([gitDir, commonDir].flatMap((d) => [d, physical(d)]).some((d) => d && atOrUnder(p, d))) return ".git/config";
	}
	return path.basename(p).toLowerCase();
}

/** Every check of verifyWall except the kernel evidence. */
export function wallTarget(w: Wall, policy: BoxPolicy, env: Env): { kind: string; path: string } | undefined {
	if (w.kind !== "path" || (w.op !== "write" && w.op !== "create") || !path.isAbsolute(w.path)) return undefined;
	const p = physical(w.path);
	if (!p) return undefined;
	const root = policy.roots.find((r) => p !== r && within(p, r));
	if (!root) return undefined;
	// Review F9: a person-only path (never-written, credential, secret, hidden) is never offered as a grant.
	if ([w.path, p].some((x) => isSecretPath(x, env) || isGuardPath(x, env) || personOnly(x, env) !== undefined)) return undefined;
	const named = protectedRel(path.relative(root, p));
	if (!named && !gitControlPaths(root, env).some((g) => atOrUnder(p, g))) return undefined;
	if (policy.allowExact.includes(p)) return undefined;
	const denied = named || policy.readOnly.some((r) => atOrUnder(p, r));
	return denied ? { kind: pathKind(p, root), path: p } : undefined;
}

/** A grantable target, only when every check holds and the kernel recorded the attempt. */
export function verifyWall(w: Wall, policy: BoxPolicy, env: Env): { kind: string; path: string } | undefined {
	return w.kind === "path" && w.evidence ? wallTarget(w, policy, env) : undefined;
}

/** The record's targets when every wall verifies; undefined when any does not (network, other, text only, ...). */
export function verifiedTargets(rec: WallRecord, env: Env): WallTarget[] | undefined {
	if (!rec.walls.length) return undefined;
	// A text wall on a path the kernel already recorded adds nothing.
	const recorded = new Set(rec.walls.flatMap((w) => (w.kind === "path" && w.evidence ? [w.path] : [])));
	const out = new Map<string, WallTarget>();
	for (const w of rec.walls) {
		if (w.kind === "path" && !w.evidence && recorded.has(w.path)) continue;
		const t = verifyWall(w, rec.policy, env);
		if (!t || w.kind !== "path" || w.op === "read") return undefined;
		out.set(t.path, { ...t, op: w.op });
	}
	return out.size ? [...out.values()] : undefined;
}

/** The kinds an answer on today's card counts under: "network", and only walls with kernel evidence. Output text never teaches. */
export function answerKinds(rec: WallRecord, env: Env): string[] {
	const out = new Set<string>();
	for (const w of rec.walls) {
		if (w.kind === "network") out.add("network");
		const t = verifyWall(w, rec.policy, env);
		if (t) out.add(t.kind);
	}
	return [...out];
}

/**
 * Review F8: the record's target is whole. The kernel puts the rule's message after the first newline; text there that
 * is not one pi-guard mark means the target itself held a newline, and the parsed path is only its start.
 */
const wholeTarget = (d: Denial) => d.mark === undefined || /^PG-[^\s]+$/.test(d.mark);

/**
 * Spec §14: the candidates a kernel denial record names, by any process of the run: a file-write denial on the same
 * canonical path, timestamped inside the run's own window [start, end]. Records without a time never count. With a mark
 * (Seatbelt), only the kernel's own record carrying exactly this run's mark counts (V32, Gemini review of P1.3, finding 1):
 * another run's record in the same window never becomes this run's evidence, so never a grant on the retry's card.
 */
export function denialEvidence(denials: Denial[], candidates: string[], start: number, end: number, mark?: string): string[] {
	const canon = (p: string) => physical(p) ?? p;
	const ours = (d: Denial) => mark === undefined || (d.kernel === true && d.mark === mark);
	const seen = new Set(denials.filter((d) => d.op.startsWith("file-write") && d.path !== "" && wholeTarget(d) && ours(d) && d.time !== undefined && d.time >= start && d.time <= end).map((d) => canon(d.path)));
	return candidates.filter((c) => seen.has(canon(c)));
}

/**
 * Spec §14: what the sandbox log says a run was refused, for an EPERM line in its output that names no path: a refused
 * connect is a network wall, a refused write a text wall. Text only, never a grant target: the log can hold other runs'
 * records from the same window. Device writes (dtrace's helper, which every process tries) are skipped.
 */
export function logWalls(denials: Denial[], start: number, end: number): Wall[] {
	const inRun = denials.filter((d) => d.time !== undefined && d.time >= start && d.time <= end);
	const writes = new Set(inRun.filter((d) => d.op.startsWith("file-write") && !d.path.startsWith("/dev/")).map((d) => d.path));
	return [...(inRun.some((d) => d.op === "network-outbound") ? [{ kind: "network" } as const] : []), ...[...writes].map((p): Wall => ({ kind: "other", text: `write ${p} (sandbox log)` }))];
}

/** Spec §6: the kernel refused an outbound connection inside the run's window [start, end], by any process. */
export function networkDenied(denials: Denial[], start: number, end: number): boolean {
	return denials.some((d) => d.op === "network-outbound" && d.time !== undefined && d.time >= start && d.time <= end);
}

/**
 * SPEC-boundary T21, I.record: the records logged beside a run's walls. Kept: a record inside the run's window [start,
 * end] that carries a pi-guard mark, or a refused setuid exec from any process (its record has no mark and names the
 * caller, not the setuid program), never a device write. attributed only for the kernel's own record with exactly this
 * run's mark: the mark is the text after the record's first newline, so a newline in a target path cannot pass it.
 */
export function recordedOf(denials: Denial[], start: number, end: number, mark: string | undefined): DenialRecord[] {
	const out: DenialRecord[] = [];
	// Gemini review G9: one record per (op, target, process, attributed), with a count past one.
	const seen = new Map<string, DenialRecord>();
	const add = (r: DenialRecord, n: number) => {
		const key = [r.op, r.target, r.process, r.attributed].join("\0");
		const had = seen.get(key);
		if (had) had.count = (had.count ?? 1) + n;
		else {
			const first = n > 1 ? { ...r, count: n } : r;
			seen.set(key, first);
			out.push(first);
		}
	};
	for (const d of denials) {
		// A folded record (G2-4) counts when its span from first to last time meets the run's window.
		if (d.time === undefined || (d.lastTime ?? d.time) < start || d.time > end) continue;
		if (d.op.startsWith("file-write") && d.path.startsWith("/dev/")) continue;
		const n = d.count ?? 1;
		if (d.op === "forbidden-exec-sugid") add({ op: d.op, target: "", process: d.process, attributed: false }, n);
		else if (d.mark?.startsWith("PG-")) add({ op: d.op, target: d.path, process: d.process, attributed: mark !== undefined && d.kernel === true && d.mark === mark }, n);
	}
	return out;
}

/** SPEC-boundary I.wall (T22): what a wall card may grant for one refused write: a folder (the folder holding the path, then one step wider), or one exact protected path inside a session folder. */
export type WallAsk =
	| { kind: "folder"; offers: string[]; undo: boolean; refused: string }
	/** onceOnly: a git hook or config path; the card offers No and Once only, as at a65ce6c (NEVER_ALWAYS, G5). */
	| { kind: "protected"; path: string; undo: boolean; refused: string; onceOnly?: true };
/** T23 P2.4: what one record's card may be: a wall card, or a refused connect to a unix socket (src/box/sockets.ts). */
export type CardAsk = WallAsk | SocketAsk;
/** A wall the agent is told about, never a card or a grant. final: no answer opens it (never lists, secrets, guard, exec, system, home). */
export type WallTold = { told: string; refused: string; final?: true };

/** One card per key: the folder first offered, or the exact path. */
export const wallKey = (a: CardAsk) => (a.kind === "folder" ? `folder:${a.offers[0]}` : a.kind === "socket" ? socketKey(a.path) : `protected:${a.path}`);

/** A system dir outside scratch (folders in os.tmpdir and /tmp stay offerable, as offLimitsRoot keeps them). */
const systemDir = (p: string) => isSystemPath(p) && !["/private/tmp", "/private/var/folders"].some((r) => within(p, r));
/**
 * Gemini review of P1.3, finding 12: shared parents a card never offers whole. /tmp itself (the box keeps it unwritable
 * with a scratch volume, review 9), the per-user temp root, and /Volumes (every mounted disk).
 */
const SHARED_PARENTS = ["/tmp", "/private/tmp", "/var/folders", "/private/var/folders", "/Volumes"];

/**
 * Why p may not be granted at all, whatever the folder: the never lists, a secret, a guard path, an exec dir, a system dir,
 * home. Exec dirs and guard paths compare folded over spellings (Gemini review of P1.3, finding 6): APFS opens ~/.LOCAL/BIN
 * and <repo>/.PI/pi-guard.json, and a linked exec dir is matched by its target.
 */
export function ungrantable(p: string, env: Env): string | undefined {
	const ps = spellings(p);
	const keys = ps.map(foldName);
	const never = ps.map((x) => neverListEntry(x, env)).find((x) => x);
	if (never) return `never list: ${never.entry}`;
	if (ps.some((x) => isGuardPath(x, env)) || keys.some((k) => isGuardPath(k, { ...env, home: foldName(env.home) }))) return "pi-guard's own settings";
	if (ps.some((x) => configuredHidden(env).some((c) => within(x, c)))) return "never list: a configured credential location";
	if (personOnly(p, env) !== undefined || ps.some((x) => isSecretPath(x, env, true))) return "a secret-named file only a person may change";
	const home = physical(env.home) ?? env.home;
	const execs = [...EXEC_DIRS.map((r) => path.join(home, r)), ...(env.pathDirs ?? []).filter((d) => path.isAbsolute(d))].flatMap(spellings).map(foldName);
	if (keys.some((x) => execs.some((d) => within(x, d)))) return "a folder of programs the machine runs";
	if (ps.some(systemDir)) return "a system folder";
	if (ps.some((x) => within(home, x))) return "the home folder";
	return undefined;
}

/** A folder a card may offer: not /, not home or above it, not a session folder's ancestor, not a system dir, holding no never entry. */
function offerable(dir: string, b: Boundary, env: Env): boolean {
	if (dir === "/" || SHARED_PARENTS.includes(dir) || systemDir(dir) || containsNever(dir, env)) return false;
	return !b.folders.some((f) => within(f.path, dir));
}

/**
 * SPEC-boundary I.wall, V32, V37 (T22): the card one kernel record may give. A grant target only from a write record the
 * kernel tagged with this run's mark (attributed); everything else is told. Inside a session folder: the exact protected
 * path (a git hook or config path once only). Outside: the folder holding the path (even when missing: Seatbelt's
 * subpath works on missing paths) and its parent, each only when offerable; none offerable: told.
 */
export function wallAsk(rec: DenialRecord, b: Boundary, env: Env): WallAsk | WallTold;
export function wallAsk(rec: DenialRecord, b: Boundary, env: Env, socket: WallSocketOpts | undefined): CardAsk | WallTold;
export function wallAsk(rec: DenialRecord, b: Boundary, env: Env, socket?: WallSocketOpts): CardAsk | WallTold {
	const s = socket ? socketAsk(rec, env, socket.penv, socket.dialer) : undefined;
	return s ?? askFromFacts(wallFacts(rec, b, env));
}

/** T23 P2.4: socket cards are on (Seatbelt, doors ready): the env socketDoorOnly reads and the door-per-call dialer. */
export interface WallSocketOpts {
	penv: NodeJS.ProcessEnv;
	dialer?: (processName: string) => string | undefined;
}

/**
 * What wallAsk reads of one record, each fact computed once (Decide.dfy WallRec models these as free booleans, and
 * test/dafny.test.ts replays askFromFacts against Decide.WallAsk).
 */
export interface WallFacts {
	refused: string;
	op: string;
	attributed: boolean;
	write: boolean;
	absolute: boolean;
	/** Why no answer opens the path (never lists, secrets, guard, exec, system, home), else undefined. */
	ungrantable?: string;
	/** The session folder holding the path, if any; then already, gitControl, protectedName. */
	folder?: { path: string; undo: boolean };
	already: boolean;
	gitControl: boolean;
	protectedName: boolean;
	/** The real path, its holder and one step wider, and whether each may be offered. */
	path: string;
	holder: string;
	wider: string;
	holderOk: boolean;
	widerOk: boolean;
}

export function wallFacts(rec: DenialRecord, b: Boundary, env: Env, control: (root: string, env: Env) => string[] = gitControlPaths): WallFacts {
	const refused = rec.target;
	const attributed = rec.attributed;
	const write = typeof rec.op === "string" && rec.op.startsWith("file-write");
	// A record from a hostile or newer log may name no string target: no path, so no grant.
	const absolute = typeof refused === "string" && path.isAbsolute(refused);
	const facts: WallFacts = { refused, op: rec.op, attributed, write, absolute, already: false, gitControl: false, protectedName: false, path: refused, holder: refused, wider: refused, holderOk: false, widerOk: false };
	if (!attributed || !write || !absolute) return facts;
	facts.ungrantable = ungrantable(refused, env);
	if (facts.ungrantable) return facts;
	const p = physical(refused) ?? refused;
	facts.path = p;
	facts.folder = b.folders.find((f) => p !== f.path && within(p, f.path));
	if (facts.folder) {
		const folder = facts.folder;
		facts.already = b.exact.includes(p);
		facts.gitControl = control(folder.path, env).some((g) => atOrUnder(p, g) || atOrUnder(p, physical(g) ?? g));
		const rel = path.relative(folder.path, p);
		// .github itself: the box denies the folder (copilot-instructions.md spans two parts), protectedRel names only the file.
		facts.protectedName = protectedRel(rel) || path.basename(rel).normalize("NFKC").toUpperCase().toLowerCase() === ".github";
		return facts;
	}
	facts.holder = path.dirname(p);
	facts.wider = path.dirname(facts.holder);
	facts.holderOk = offerable(facts.holder, b, env);
	facts.widerOk = facts.wider !== facts.holder && offerable(facts.wider, b, env);
	return facts;
}

/** SPEC-boundary I.wall, V32, V37: the card or the told text from a record's facts (Decide.dfy WallAsk). */
export function askFromFacts(f: WallFacts): WallAsk | WallTold {
	const refused = f.refused;
	if (!f.attributed) return { told: "not attributed to this run", refused };
	if (!f.write) return { told: `refused ${f.op}`, refused };
	if (!f.absolute) return { told: "no path to grant", refused };
	if (f.ungrantable) return { told: f.ungrantable, refused, final: true };
	if (f.folder) {
		if (f.already) return { told: "already granted", refused };
		if (f.gitControl) return { kind: "protected", path: f.path, undo: f.folder.undo, refused, onceOnly: true };
		if (f.protectedName) return { kind: "protected", path: f.path, undo: f.folder.undo, refused };
		return { told: "not a protected path in a session folder", refused };
	}
	if (!f.holderOk) return { told: "no folder outside the session can be offered for it", refused };
	return { kind: "folder", offers: f.widerOk ? [f.holder, f.wider] : [f.holder], undo: false, refused };
}

/** A file name no card target carries: the write a folder answer is replayed through (replayable). */
const REPLAY_CHILD = "pi-guard-replay";

/**
 * SPEC-boundary I.wall, V37 (T22, P1.4): a session answer read back from the branch at session_start still holds. The
 * session file can be edited outside the box, so each answer goes through the card's own check again (wallFacts,
 * askFromFacts) over the boundary now: an exact path only when that card names the same path and is not once only; a
 * folder only when that card's first offer is its key and it offers the answer, the wider offer dropped when it holds a
 * folder refused on the branch (as wallCardsAt drops it). A path not as the card wrote it (its real path) fails to match.
 * The grant's undo is the card's, never the entry's. Gemini review of P1.4, findings 1, 2, 4, 6, 7. control: a replay of many
 * answers reads each folder's git paths once (finding 8).
 */
export function replayable(a: { key: string; kind: "folder" | "protected"; path: string }, b: Boundary, env: Env, refusals: Iterable<string> = [], control: (root: string, env: Env) => string[] = gitControlPaths): { undo: boolean } | undefined {
	if (!path.isAbsolute(a.path) || ungrantable(a.path, env) !== undefined) return undefined;
	if (a.kind === "protected") {
		if (a.key !== `protected:${a.path}`) return undefined;
		const card = askFromFacts(wallFacts({ op: "file-write-create", target: a.path, process: "", attributed: true }, b, env, control));
		return !("told" in card) && card.kind === "protected" && card.path === a.path && !card.onceOnly ? { undo: card.undo } : undefined;
	}
	const first = a.key.slice("folder:".length);
	if (!path.isAbsolute(first)) return undefined;
	const card = askFromFacts(wallFacts({ op: "file-write-create", target: path.join(first, REPLAY_CHILD), process: "", attributed: true }, b, env));
	if ("told" in card || card.kind !== "folder" || card.offers[0] !== first) return undefined;
	const refused = [...refusals];
	const offers = card.offers.length > 1 && refused.some((k) => k.startsWith("folder:") && within(k.slice("folder:".length), card.offers[1])) ? [first] : card.offers;
	return offers.includes(a.path) ? { undo: card.undo } : undefined;
}

/** SPEC-boundary V33: a card is shown for a key the session has neither answered (session scope) nor refused. */
export const stillAsked = (a: CardAsk, s: { refused(key: string): boolean; answers: ReadonlyMap<string, unknown> }) => !s.refused(wallKey(a)) && !s.answers.has(wallKey(a));

/** wallAsk for each record of a run, one per refused thing: deduplicated by wallKey, a told wall by its text and path. */
export function wallAsks(recs: readonly DenialRecord[], b: Boundary, env: Env): (WallAsk | WallTold)[];
export function wallAsks(recs: readonly DenialRecord[], b: Boundary, env: Env, socket: WallSocketOpts | undefined): (CardAsk | WallTold)[];
export function wallAsks(recs: readonly DenialRecord[], b: Boundary, env: Env, socket?: WallSocketOpts): (CardAsk | WallTold)[] {
	const seen = new Set<string>();
	const out: (CardAsk | WallTold)[] = [];
	for (const r of recs) {
		const a = wallAsk(r, b, env, socket);
		const key = "told" in a ? `told:${a.told}\0${a.refused}` : wallKey(a);
		if (seen.has(key)) continue;
		seen.add(key);
		out.push(a);
	}
	return out;
}

/** Spec §13: after 3 allows and no denies for a kind in a project, the card's focus starts on Always. */
export function wallFocus(h: { allows: number; denies: number }): "once" | "always" {
	return h.allows >= 3 && h.denies === 0 ? "always" : "once";
}