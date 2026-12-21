/**
 * pi-guard screens as pure functions: model -> lines for a width and a theme.
 * The extension wraps them in ctx.ui.custom components; tests call them directly.
 */
import { withCodeBearingSnapshot } from "./code-bearing.ts";
import { Key, matchesKey, truncateToWidth, visibleWidth, wrapTextWithAnsi } from "@earendil-works/pi-tui";
import type { Decision, ScriptChangeInfo, Thresholds } from "./decide.ts";
import { callEnv, gateOf } from "./gate.ts";
import { folderScope, folderTrustRefusal, type TrustedDir } from "./trusted-dirs.ts";
import { type Env, physical, positional, tagsOf, within } from "./effects.ts";
import { examples, type OfferPlan, scriptExamples, type What, WHATS, type Where, WHERES } from "./offers.ts";
import { remoteScript, REMOTE_ENV } from "./remote.ts";
import { commandGroups, DYN, type SimpleCommand } from "./parse.ts";
import { allowCovers } from "./grants.ts";
import { conflicts, describeHuman, type Effect, matches, type Rule, ruleLabel, type Subject, tildePath, whereLabel } from "./rules.ts";
import { describeScript, inspectScriptEntry, type ScriptDiskStatus, type ScriptEntry, type ScriptScope, type Sha256Digest, shortHash } from "./scripts.ts";
import type { SavedRule, Scope } from "./store.ts";
import { type WallAsk, wallFocus, type WallTarget } from "./box/walls.ts";
import type { Boundary } from "./boundary.ts";
import { type Admission, admitEntryFor, type ToolIdentity } from "./admit.ts";

export type Color = "accent" | "warning" | "error" | "success" | "dim" | "muted" | "text";
export interface ThemeLike {
	fg(color: Color, text: string): string;
	bold(text: string): string;
	/** Background fill; pi's theme supports the `selectedBg` token. */
	bg(color: "selectedBg", text: string): string;
	/** Swap foreground and background (pi's theme.inverse). */
	inverse(text: string): string;
}

/** A card answers input only after this much quiet since it appeared, so typing meant for something else cannot answer it. */
export const KEY_GUARD_MS = 400;
/** The quiet time after a dropped paste or burst. Longer than the 300 ms herdr waits between a pasted prompt and its Enter. */
export const PASTE_GUARD_MS = 1500;
/** A key acts only if no other input comes within this long of it. Shorter than the fastest key repeat. */
export const KEY_SETTLE_MS = 10;

/** Runs fn after ms unless the returned cancel is called first. */
export type Defer = (fn: () => void, ms: number) => () => void;
const timer: Defer = (fn, ms) => {
	const t = setTimeout(fn, ms);
	return () => clearTimeout(t);
};

const PASTE_START = "\x1b[200~";

/**
 * The quiet period of one card. It starts when the card shows, and every early key or click starts it again.
 * pi-tui splits a stdin chunk into one handleInput call per key and makes them all in one tick, so text sent
 * with its Enter looks like single keys. A key therefore acts only after KEY_SETTLE_MS with no other input.
 * A paste or a burst starts a longer wait, PASTE_GUARD_MS, because the Enter that submits it can come later.
 * A burst is any input within KEY_SETTLE_MS of the one before it, whether or not the card reads either key.
 */
export class KeyGuard {
	private readyAt?: number;
	private lastInputAt?: number;
	private cancelHeld?: () => void;

	constructor(
		private now: () => number,
		private defer: Defer = timer,
		private ms = KEY_GUARD_MS,
	) {}

	/** The card is on screen. Later renders keep the running wait. */
	shown(): void {
		this.readyAt ??= this.now() + this.ms;
	}

	/** The card is back in front after another one closed. */
	refocused(): void {
		this.restart();
	}

	/** Forget a held key and wait ms from now. A longer wait that is already running stays. */
	restart(ms = this.ms): void {
		this.drop();
		this.readyAt = Math.max(this.readyAt ?? 0, this.now() + ms);
	}

	/** Whether a click counts now. One that does not count starts the wait again. */
	accept(): boolean {
		if (this.readyAt !== undefined && this.now() >= this.readyAt) return true;
		this.restart();
		return false;
	}

	/**
	 * One input event from pi-tui: a single key, or a whole paste inside its markers. `act` runs after
	 * KEY_SETTLE_MS when the key came after the quiet time and stood alone. A paste, or a key that
	 * comes within KEY_SETTLE_MS of the input before it, drops everything and waits PASTE_GUARD_MS.
	 * A key the card has no use for (known is false) is text meant for something else, so it starts
	 * the wait again.
	 */
	key(data: string, act: () => void, known = true): void {
		const t = this.now();
		const burst = this.cancelHeld !== undefined || (this.lastInputAt !== undefined && t - this.lastInputAt < KEY_SETTLE_MS);
		this.lastInputAt = t;
		if (burst || data.includes(PASTE_START)) return this.restart(PASTE_GUARD_MS);
		if (!known) return this.restart();
		if (!this.accept()) return;
		let ran = false;
		const cancel = this.defer(() => {
			ran = true;
			this.cancelHeld = undefined;
			act();
		}, KEY_SETTLE_MS);
		if (!ran) this.cancelHeld = cancel;
	}

	/** Forget a held key, for a card that closed or lost focus. */
	drop(): void {
		this.cancelHeld?.();
		this.cancelHeld = undefined;
	}
}

/** Raw terminal input -> "enter" | "escape" | arrows | "tab" | "shift+tab" | the typed character. */
export function keyName(data: string): string {
	for (const k of [Key.enter, Key.escape, Key.up, Key.down, Key.left, Key.right, Key.shift("tab"), Key.tab] as const) if (matchesKey(data, k)) return k;
	return data;
}

// ---------------------------------------------------------------------------
// Layout helpers
// ---------------------------------------------------------------------------

function wrap(text: string, width: number, indent = ""): string[] {
	const w = Math.max(10, width - visibleWidth(indent));
	return wrapTextWithAnsi(text, w).map((l) => truncateToWidth(indent + l, width));
}

/** Left and right on one line when they fit, else two lines. */
function spread(left: string, right: string, width: number): string[] {
	const gap = width - visibleWidth(left) - visibleWidth(right);
	if (gap >= 2) return [left + " ".repeat(gap) + right];
	return [truncateToWidth(left, width), truncateToWidth(right, width)];
}

/** Pack items into as few lines as fit. */
function pack(items: string[], width: number, sep = "   "): string[] {
	const out: string[] = [];
	let cur = "";
	for (const it of items) {
		const next = cur ? cur + sep + it : it;
		if (cur && visibleWidth(next) > width) {
			out.push(cur);
			cur = it;
		} else cur = next;
	}
	if (cur) out.push(truncateToWidth(cur, width));
	return out;
}

function rule(width: number, t: ThemeLike, color: Color): string {
	return t.fg(color, "─".repeat(Math.max(1, width)));
}

/** A clickable cell range on one rendered line. `key` is what a click sends to the screen's state. */
export interface Region {
	row: number;
	x0: number;
	x1: number;
	key: string;
}

/** Rendered lines plus their click regions (for fullscreen mouse input). */
export interface Screen {
	lines: string[];
	regions: Region[];
}

interface Hint {
	text: string;
	key?: string;
}

/**
 * A key hint. Secondary keys are a shaded key cap plus label; the primary action is a filled block.
 * `hot` (mouse hover) changes colours only, never the width.
 */
function key(t: ThemeLike, k: string, label: string, primary: false | Color = false, hot = false): string {
	if (primary) return hot ? t.bg("selectedBg", t.bold(t.fg(primary, ` ${k}  ${label} `))) : t.inverse(t.bold(t.fg(primary, ` ${k}  ${label} `)));
	if (hot) return `${t.bg("selectedBg", t.bold(t.fg("accent", ` ${k} `)))} ${t.bold(t.fg("text", label))}`;
	return `${t.bg("selectedBg", t.fg("text", ` ${k} `))} ${t.fg("muted", label)}`;
}

/** A key hint that a click on it sends as `id` (no id: not clickable). */
function hint(t: ThemeLike, hover: string | undefined, id: string | undefined, k: string, label: string, primary: false | Color = false): Hint {
	return { text: key(t, k, label, primary, id !== undefined && hover === id), key: id };
}

/** pack() the hints onto `out`, recording each clickable hint's cells. */
function packHints(out: string[], regions: Region[], hints: Hint[], width: number, sep = "   "): void {
	const sw = visibleWidth(sep);
	let row = out.length;
	let x = -1;
	for (const h of hints) {
		const w = visibleWidth(h.text);
		if (x >= 0 && x + sw + w > width) {
			row++;
			x = -1;
		}
		const x0 = x < 0 ? 0 : x + sw;
		if (h.key !== undefined && x0 < width) regions.push({ row, x0, x1: Math.min(width, x0 + w), key: h.key });
		x = x0 + w;
	}
	out.push(...pack(hints.map((h) => h.text), width, sep));
}

function cell(text: string, w: number): string {
	const s = truncateToWidth(text, w);
	return s + " ".repeat(Math.max(0, w - visibleWidth(s)));
}

export function tilde(p: string, env: Env): string {
	return within(p, env.home) ? `~${p.slice(env.home.length)}` : p;
}

/** Make terminal controls, invisible format characters and line or paragraph separators visible before passing command-derived text to the theme (review P2.3 #6). */
export function printable(text: string): string {
	return text.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, (ch) => {
		const escaped = JSON.stringify(ch).slice(1, -1);
		if (escaped !== ch && !/[\p{Cf}\p{Zl}\p{Zp}]/u.test(escaped)) return escaped;
		const cp = ch.codePointAt(0) ?? 0;
		return cp > 0xffff ? `\\u{${cp.toString(16)}}` : `\\u${cp.toString(16).padStart(4, "0")}`;
	});
}

export function cmdText(c: SimpleCommand, env?: Env): string {
	const show = (a: string) => (a === DYN || a.includes(DYN) ? "<dynamic>" : /\s/.test(a) ? JSON.stringify(a) : env && a.startsWith("/") ? tilde(a, env) : a);
	return printable([c.argv0, ...c.args.map(show)].join(" "));
}

// ---------------------------------------------------------------------------
// Ask model
// ---------------------------------------------------------------------------

export interface PushDiff {
	commits: number;
	files: string[];
	secretFound: boolean;
	binary?: boolean;
	lines: string[];
}

export interface AskInput {
	folder?: TrustedDir;
	tool: string;
	/** Raw command or "edit <path>". */
	label: string;
	cwd: string;
	env: Env;
	decision: Decision;
	plan: OfferPlan;
	saved: SavedRule[];
	thresholds: Thresholds;
	trusted: boolean;
	taint?: { what: string; file: string | null; stepsAgo: number };
	/** On a tainted card: the one host this call sends data to, offered for the rest of the session. */
	egressHost?: string;
	pushDiff?: PushDiff;
	/** Spec §6: why the sandbox could not run it, on a re-run after a wall. */
	wallNote?: string[];
	/** Spec §6: the command's last sandboxed run hit a network wall. */
	netWall?: boolean;
	/** Why a call the policy allowed still gets a card (after a sandboxed run). */
	allowedWhy?: string;
	/** Why an asked call could not run in the sandbox, e.g. "not sandboxed: checkpoint too-slow (add)". */
	boxRefusal?: string;
	/** SPEC-boundary V34 (T22, G21): a yes runs the call in the sandbox, never on the host. */
	boxOnYes?: boolean;
	/** Changed/unverifiable script details (defaults to decision.scriptChange). */
	scriptChange?: ScriptChangeInfo;
	/** Recognized script target (defaults to plan.scriptTarget). */
	scriptTarget?: { path: string; invocationPath?: string; runner: string | null; sha256: Sha256Digest };
	/** Saved script entries used to preview replacements and shadow clearing. */
	savedScripts?: readonly ScriptEntry[];
	/** Optional override returning higher-precedence mutable scopes shadowing a script target. */
	shadowingScopes?: (scope: ScriptScope, target: { path: string; invocationPath?: string; runner: string | null }) => ScriptScope[];
}

export interface Part {
	text: string;
	role: "dir" | "needs" | "readonly" | "rule" | "covered";
}

export interface Option {
	kind: "rule" | "script";
	where: Where;
	what: What;
	label: string;
	rule: string;
	covers: string[];
	asks: string[];
	check: { ok: boolean; text: string };
	note?: string;
}

export interface AskModel {
	folder?: TrustedDir;
	tool: string;
	tainted: boolean;
	title: string;
	chip: { text: string; color: Color };
	parts: Part[];
	ssh?: { source: string; scripts: string[] };
	effects: string;
	reason: string;
	onceLabel: string;
	cantRemember?: string;
	options: Option[];
	whereLabels: Record<Where, string>;
	details: {
		parsed: { text: string; role: string; effects: string }[];
		checks: { mark: string; color: Color; text: string; sub?: string[] }[];
		saw: [string, string][];
		probs?: { allow: number; ask: number; deny: number };
	};
	taintNote?: string;
	egressHost?: string;
	diffSummary?: string;
	diffLines: string[];
	wallNote?: string[];
	boxRefusal?: string;
	boxNote?: string;
	scriptChange?: ScriptChangeInfo;
	scriptTarget?: { path: string; invocationPath?: string; runner: string | null; sha256: Sha256Digest };
	scriptChangeLine?: string;
}

const PKG = new Set(["npm", "pnpm", "yarn", "bun"]);
const SCRIPT_SUB = new Set(["run", "test", "t", "start", "build", "lint", "exec", "dev"]);

export function effectPhrases(c: SimpleCommand, env: Env): string[] {
	const tags = tagsOf(c, env);
	const out: string[] = [];
	if (PKG.has(c.program) && SCRIPT_SUB.has(positional(c)[0] ?? "")) out.push("runs package scripts");
	if (tags.has("push")) out.push("pushes to a remote");
	if (tags.has("publish")) out.push("publishes");
	if (tags.has("destructive")) out.push("deletes data");
	if (tags.has("write-outside")) out.push("writes outside the project");
	if (tags.has("secret-read")) out.push("reads a secret file");
	if (tags.has("inline-code")) out.push("runs inline code");
	if (tags.has("remote-exec")) out.push("runs a command on another machine");
	if (tags.has("privileged")) out.push("runs as root");
	if (c.dynamic) out.push("has parts known only at run time");
	return out;
}

export function riskOf(d: Decision): { text: string; color: Color } {
	const pa = d.jev?.probabilities?.allow;
	if (pa === undefined) return d.envelopeReason === "a saved ask rule matches" ? { text: "rule", color: "warning" } : { text: "no Jev", color: "muted" };
	const r = 1 - pa;
	const level = r < 0.34 ? "low" : r < 0.67 ? "med" : "high";
	return { text: `risk ${level} · ${r.toFixed(2)}`, color: level === "low" ? "success" : level === "med" ? "warning" : "error" };
}

function scopeName(s: Scope | "config"): string {
	return s === "session" ? "session" : s === "config" ? "config" : s;
}

function jevReason(d: Decision, t: Thresholds): string {
	if (!d.jev) return "Jev is not set up, so it asks.";
	if (d.jev.error || !d.jev.probabilities) return `Jev was unavailable (${(d.jev.error ?? "no answer").slice(0, 60)}), so it asks.`;
	const pa = d.jev.probabilities.allow ?? 0;
	if (!d.envelope) {
		const why = d.envelopeReason ?? "it is outside what Jev may allow";
		return pa >= t.allowMin ? `Jev calls it routine, but ${why}, so it asks once.` : `Jev is unsure (allow ${pa.toFixed(2)}) and ${why}, so it asks.`;
	}
	return `Jev gives it ${pa.toFixed(2)} to allow, below the ${t.allowMin} bar, so it asks.`;
}

/** Who allowed a call that still gets a card after a sandboxed run. */
function allowedBy(d: Decision, parts: Part[], env: Env): string {
	const labels = [...new Set((d.matched ?? []).map((r) => `“${ruleLabel(r, env)}”`))];
	const readonly = parts.some((p) => p.role === "readonly");
	if (d.stage === "rule" && labels.length) return `Your rule${labels.length > 1 ? "s" : ""} ${labels.join(", ")}${readonly ? " and read-only checks cover" : labels.length > 1 ? " cover" : " covers"} it`;
	if (d.stage === "rule") return "Read-only checks cover it";
	if (d.stage === "jev") return "Jev allowed it";
	if (d.stage === "script-allow") return "Your checksum-pinned script covers it";
	if (d.stage === "host-trust") return "Your host trust covers it";
	if (d.stage === "folder-trust") return "Folder trust covers it";
	if (d.stage === "builtin") return "pi-guard's built-in checks allow it";
	return "It is allowed";
}

function nearMissWhy(r: Rule, s: Subject | undefined): string {
	if (!s || s.tool !== "bash") return "does not match";
	const sub = positional(s.cmd)[0];
	if ((r.argv ?? [])[0] !== undefined && r.argv?.[0] !== sub) return "other subcommand";
	return "different args, flags or place";
}

function sawFromState(state: Record<string, unknown> | undefined, env: Env, binaryPatch?: boolean): [string, string][] {
	if (!state) return [];
	const msgs = Array.isArray(state.recent_user_messages) ? (state.recent_user_messages as string[]) : [];
	const out: [string, string][] = [];
	const q = (s: string, n: number) => `“${s.replace(/\s+/g, " ").slice(0, n)}${s.length > n ? "…" : ""}”`;
	out.push(["you said", msgs.length ? q(msgs[msgs.length - 1], 70) : "nothing yet"]);
	out.push(["earlier", `${Math.max(0, msgs.length - 1)} messages`]);
	const git = state.git as { branch?: string; dirty?: string } | undefined;
	if (git) {
		const n = (git.dirty?.match(/\d+/g) ?? []).slice(0, 2).reduce((a, b) => a + Number(b), 0);
		out.push(["git", `${git.branch || "detached"} · ${git.dirty === undefined ? "status unavailable" : git.dirty === "clean" ? "clean" : `${n} changed`}`]);
	}
	if (typeof state.project_instructions === "string") {
		const line = state.project_instructions.split("\n").find((l) => l.trim() && !l.startsWith("#")) ?? "";
		out.push(["AGENTS.md", q(line.trim(), 50)]);
	}
	if (typeof state.working_directory === "string") out.push(["cwd", tilde(state.working_directory, env)]);
	const redacted = (JSON.stringify(state).match(/\[REDACTED\]/g) ?? []).length;
	out.push(["secrets", redacted ? `${redacted} values redacted` : binaryPatch ? "binary contents were not scanned" : "none found"]);
	return out;
}

function sameScriptTarget(
	a: { path: string; invocationPath?: string; runner: string | null },
	b: { path: string; invocationPath?: string; runner: string | null },
): boolean {
	if (a.runner !== b.runner) return false;
	if (a.path === b.path) return true;
	if (a.invocationPath !== undefined && (a.invocationPath === b.invocationPath || a.invocationPath === b.path)) return true;
	if (b.invocationPath !== undefined && b.invocationPath === a.path) return true;
	return false;
}

function canonicalDisplayEnv(env: Env): Env {
	return {
		...env,
		root: physical(env.root) ?? env.root,
		home: physical(env.home) ?? env.home,
	};
}

export function buildAskModel(i: AskInput): AskModel {
	const { decision: d, plan } = i;
	const env = withCodeBearingSnapshot(i.env);
	const rules = i.saved.map((s) => s.rule);
	const tainted = d.stage === "monitor";
	const scriptChange = i.scriptChange ?? d.scriptChange;
	const scriptTarget = i.scriptTarget ?? plan.scriptTarget;
	const displayEnv = scriptChange || scriptTarget || plan.scriptOptions?.length ? canonicalDisplayEnv(env) : env;
	const cmds = d.parsed?.commands ?? [];
	const own = callEnv(d.parsed, env);
	const judged = d.subjects.map((subject, idx) => {
		const sm = d.scriptMatches?.[idx];
		if (sm?.status === "changed" || sm?.status === "unverifiable") return { subject, role: "needs" as Part["role"] };
		if (sm?.status === "allow") return { subject, role: (tainted ? "needs" : "rule") as Part["role"] };
		const { covered } = gateOf(subject, rules, own);
		const role: Part["role"] = !covered.ok || (tainted && covered.rule) ? "needs" : covered.role ?? (covered.rule ? "rule" : "covered");
		return { subject, role };
	});
	const transports = new Set(judged.flatMap(({ subject: s }) => s.tool === "bash" && s.outer && !s.outer.alt ? [s.outer] : []));
	const ssh = cmds.some((c) => c.program === "ssh") ? {
		source: printable(i.label),
		scripts: [...transports].flatMap((outer) => {
			const remote = remoteScript(outer);
			return remote ? [`on ${remote.host} (from login directory): ${printable(remote.script)}`] : [];
		}),
	} : undefined;
	const commands = judged.flatMap(({ subject: s, role }) => {
		// A local cwd alternative runs the same expanded script in the same remote cwd.
		if (s.tool !== "bash" || s.outer?.alt) return [];
		const place = s.host ? REMOTE_ENV : env;
		const text = (s.host ? `${s.host}: ` : "") + cmdText(s.cmd, s.host || s.cmd.program === "ssh" ? undefined : env);
		return [{ text, role, alt: s.cmd.alt, host: s.host, cwd: s.cmd.cwd, effects: effectPhrases(s.cmd, place) }];
	});
	const groups = commandGroups(commands);
	const parts: Part[] = groups.map((group) => {
		const first = group[0];
		const role = group.some((c) => c.role === "needs") ? "needs" : group.every((c) => c.role === first.role) ? first.role : "covered";
		return { text: first.text, role };
	});
	if (!parts.length) parts.push({ text: printable(i.label), role: "needs" });
	const needs = parts.filter((p) => (i.allowedWhy ? p.role !== "dir" && p.role !== "readonly" : p.role === "needs")).map((p) => p.text);
	const net = i.netWall || cmds.some((c) => tagsOf(c, env).has("net"));
	const actions = groups.filter((_, index) => parts[index].role !== "dir");
	const phrases = [...new Set(actions.flat().flatMap((c) => c.effects))];
	const locations = actions.length ? actions : groups;
	const last = locations.at(-1);
	const dirs = last?.map((c) => c.cwd) ?? [i.cwd];
	const host = last?.[0].host;
	const shared = !ssh || locations.every((g) => g[0].host === host && g.length === dirs.length && g.every((c, n) => c.cwd === dirs[n]));
	// A policy cwd under the remote-home stand-in could also be a literal absolute path.
	const showDir = shared && !(host && dirs.some((dir) => dir !== null && within(dir, REMOTE_ENV.home)));
	const where = dirs.map((dir) => dir === null ? "an unknown dir" : host ? dir : tilde(dir, env)).join(" or ");
	const location = showDir ? printable(`in ${where}${host ? ` on ${host}` : ""}`) : undefined;
	const scriptInfo = scriptTarget ? printable(`script ${tildePath(scriptTarget.path, displayEnv)} (${shortHash(scriptTarget.sha256)})`) : undefined;
	const effects =
		i.tool === "bash"
			? [`needs OK: ${needs.join(", ") || "—"}`, scriptInfo, location, net ? "uses the network" : "no network", ...phrases].filter(Boolean).join(" · ")
			: `needs OK: ${i.label} · ${d.envelopeReason ?? "inside the project"}`;
	const nearMiss = d.nearMisses?.[0];
	const uncovered = judged.filter((j) => j.role === "needs").map((j) => j.subject);
	const hosts = [...new Set(uncovered.map((s) => (s.tool === "bash" ? s.host : undefined)))];
	const onHosts = hosts.length > 0 && hosts.every((h): h is string => h !== undefined);
	const lead = i.allowedWhy
		? `${allowedBy(d, parts, env)}, but ${i.allowedWhy}.`
		: nearMiss
		? `Your rule “${ruleLabel(nearMiss, env)}” doesn't cover it.`
		: onHosts
			? `No rule covers commands on ${hosts.length === 1 ? hosts[0] : `${hosts.slice(0, -1).join(", ")} or ${hosts.at(-1)}`}.`
			: "No saved rule covers it.";
	const refusal = i.tool !== "bash" && folderTrustRefusal(env);
	const scriptChangeLine =
		d.stage === "script-changed" && scriptChange
			? scriptChange.status === "changed" && scriptChange.actual
				? printable(`checksum (${scriptChange.scope}): ${shortHash(scriptChange.expected)} -> ${shortHash(scriptChange.actual)} (${tildePath(scriptChange.path, displayEnv)})`)
				: printable(`script (${scriptChange.scope}, ${shortHash(scriptChange.expected)}): ${scriptChange.reason}`)
			: undefined;
	const reason = i.allowedWhy
		? `${lead}${d.jev ? "" : " Jev was not asked."}`
		: d.stage === "script-changed"
			? scriptChange?.status === "changed" && scriptChange.actual
				? `Pinned script ${tildePath(scriptChange.path, displayEnv)} (${scriptChange.scope}) changed since it was allowlisted. Review before running.`
				: scriptChange
					? `Pinned script ${tildePath(scriptChange.path, displayEnv)} (${scriptChange.scope}) could not be verified: ${scriptChange.reason}.`
					: `${d.reason}.`
		: d.stage === "provenance"
			? `${d.reason}. Saved rules don't apply to it; check the value before you allow it.`
			: d.stage === "fallback" && d.reason.startsWith("cannot resolve")
				? `${d.reason}, so it asks.`
				: `${lead} ${jevReason(d, i.thresholds)}`;

	// Remember options
	const nonAllow = rules.filter((r) => r.effect !== "allow");
	const ruleOptions: Option[] = plan.options.map((o) => {
		const ex = i.tool === "bash" ? examples(i.label, o.rules, i.cwd, env, rules) : { covers: [i.label.replace(/^\w+ /, "")], asks: [] };
		const clash = conflicts([...o.rules, ...nonAllow]).filter((c) => o.rules.includes(c.allow));
		return {
			kind: "rule",
			where: o.where,
			what: o.what,
			label: printable(o.rules.map((r) => ruleLabel(r, env)).join(" + ")),
			rule: printable(`allow ${o.rules.map((r) => describeHuman(r, env)).join(" + ")}${o.where === "session" ? " until pi exits" : ""}`),
			covers: ex.covers.map(printable),
			asks: ex.asks.map(printable),
			check: clash.length
				? { ok: false, text: printable(`“${ruleLabel(clash[0].deny, env)}” still ${clash[0].deny.effect === "deny" ? "blocks" : "asks"} first`) }
				: { ok: true, text: `no wider than what you approved · no clash with ${i.saved.length} saved rules` },
		};
	});

	const findShadows = (scope: ScriptScope, target: { path: string; invocationPath?: string; runner: string | null }): ScriptScope[] => {
		if (i.shadowingScopes) return i.shadowingScopes(scope, target);
		if (!i.savedScripts?.length) return [];
		const higher: ScriptScope[] =
			scope === "session" ? [] : scope === "project" ? ["session"] : ["session", ...(i.trusted ? (["project"] as const) : [])];
		return higher.filter((sc) => i.savedScripts!.some((e) => !e.source && e.scope === sc && sameScriptTarget(e, target)));
	};

	const scriptOptions: Option[] = (plan.scriptOptions ?? []).map((o) => {
		const covers: string[] = [];
		const asks: string[] = [];
		const replaces: string[] = [];
		const shadowSet = new Set<ScriptScope>();

		o.entries.forEach((entry, idx) => {
			const ex = scriptExamples(o.targets[idx] ?? o.targets[0], entry, displayEnv);
			for (const c of ex.covers) if (!covers.includes(c)) covers.push(c);
			for (const a of ex.asks) if (!asks.includes(a)) asks.push(a);

			const existing = i.savedScripts?.find((e) => !e.source && e.scope === o.where && sameScriptTarget(e, entry));
			const oldSha =
				existing?.sha256 ??
				(scriptChange && scriptChange.scope === o.where && scriptChange.path === entry.path && scriptChange.runner === entry.runner
					? scriptChange.expected
					: undefined);
			if (oldSha !== undefined) {
				const rep = `replaces ${shortHash(oldSha)} -> ${shortHash(entry.sha256)}`;
				if (!replaces.includes(rep)) replaces.push(rep);
			}
			for (const sc of findShadows(o.where, entry)) shadowSet.add(sc);
		});

		const clashRule = nonAllow.find((r) => o.targets.some((t) => matches(r, t, own)));
		const shadows = [...shadowSet];
		const shadowText = shadows.length > 0 ? `(also clears shadowing ${shadows.join(", ")} pin)` : undefined;
		const updateSummary = [...replaces, shadowText].filter(Boolean).join(" ");
		const argsNote = o.what === "script-args" ? "Note: the script body controls how passed arguments are used." : undefined;
		const check = clashRule
			? { ok: false, text: printable(`“${ruleLabel(clashRule, env)}” still ${clashRule.effect === "deny" ? "blocks" : "asks"} first`) }
			: { ok: true, text: printable(updateSummary || "pinned by sha256 · re-asks if the file changes") };
		const noteParts = [...(clashRule && updateSummary ? [updateSummary] : []), ...(argsNote ? [argsNote] : [])];

		return {
			kind: "script",
			where: o.where,
			what: o.what,
			label: printable(o.entries.map((e) => describeScript(e, displayEnv)).join(" + ")),
			rule: printable(
				`allow script ${o.entries.map((e) => `${describeScript(e, displayEnv)} [${shortHash(e.sha256)}]`).join(" + ")}${o.where === "session" ? " until pi exits" : ""}`,
			),
			covers: covers.map(printable),
			asks: asks.map(printable),
			check,
			...(noteParts.length ? { note: printable(noteParts.join(" · ")) } : {}),
		};
	});

	const options: Option[] = [...ruleOptions, ...scriptOptions];

	// Details
	const labels = { dir: "sets dir", readonly: "read-only", needs: "needs OK", rule: "rule", covered: "covered" };
	const parsed = commands.map(({ text, role, effects }) => ({ text, role: labels[role], effects: effects.join(" · ") }));
	const checks: AskModel["details"]["checks"] = [{ mark: "✓", color: "success", text: "hard-deny  clear" }];
	checks.push(i.taint ? { mark: "▲", color: "warning", text: `session trace  ${i.taint.what}` } : { mark: "✓", color: "success", text: "session trace  clean" });
	if (scriptChange) {
		checks.push({ mark: "!", color: "warning", text: printable(`script checksum  ${scriptChange.reason}`) });
	}
	const misses = d.nearMisses ?? [];
	const scopeOf = (r: Rule) => scopeName(i.saved.find((s) => s.rule === r)?.source ?? i.saved.find((s) => s.rule === r)?.scope ?? "session");
	const firstNeeds = uncovered[0];
	checks.push(
		misses.length
			? { mark: "–", color: "muted", text: "saved rules  near miss:", sub: misses.slice(0, 3).map((r) => printable(`${ruleLabel(r, env)} (${scopeOf(r)}) — ${nearMissWhy(r, firstNeeds)}`)) }
			: { mark: "–", color: "muted", text: `saved rules  none cover it (${i.saved.length} saved)` },
	);
	const risk = riskOf(d);
	if (d.jev?.probabilities) checks.push({ mark: "✓", color: "success", text: `Jev  ${risk.text.replace("risk ", "")} · ${Math.round(d.jev.latencyMs)} ms` });
	else if (d.jev) checks.push({ mark: "!", color: "warning", text: `Jev  unavailable: ${(d.jev.error ?? "no answer").slice(0, 60)}` });
	else checks.push({ mark: "–", color: "muted", text: "Jev  not consulted" });
	checks.push(
		d.envelope && !tainted
			? { mark: "✓", color: "success", text: `can Jev allow?  yes, at allow ≥ ${i.thresholds.allowMin}` }
			: { mark: "!", color: "warning", text: printable(`can Jev allow?  no — ${tainted ? "session read a secret" : (d.envelopeReason ?? "outside the envelope")}`) },
	);
	const p = d.jev?.probabilities;

	// Tainted
	let taintNote: string | undefined;
	let diffSummary = i.taint && d.binaryPatch ? "binary contents were not scanned" : undefined;
	if (tainted && i.taint) {
		const paused = i.saved.find((s) => d.subjects.some((x) => allowCovers(s.rule, x, env)));
		const file = i.taint.file ? (within(i.taint.file, env.root) ? i.taint.file.slice(env.root.length + 1) : tilde(i.taint.file, env)) : i.taint.what;
		const ago = i.taint.stepsAgo <= 1 ? "just now" : `${i.taint.stepsAgo} steps ago`;
		taintNote = `${paused ? `Your “always: ${ruleLabel(paused.rule, env)} (${scopeName(paused.source ?? paused.scope)})” rule is paused. ` : ""}This session read ${file} ${ago}, so anything that sends data out asks first.`;
		if (i.pushDiff) {
			const f = i.pushDiff.files;
			const scan = [
				i.pushDiff.secretFound ? "secret-like values found in the diff" : undefined,
				i.pushDiff.binary ? "binary contents were not scanned" : undefined,
			].filter(Boolean).join(" · ") || "no secret values found in the diff";
			diffSummary = `diff to push: ${i.pushDiff.commits} commit${i.pushDiff.commits === 1 ? "" : "s"} · ${f.slice(0, 3).join(", ")}${f.length > 3 ? ` +${f.length - 3}` : ""} · ${scan}`;
		}
	}
	const isPush = cmds.some((c) => tagsOf(c, env).has("push"));
	if (tainted && isPush && !i.pushDiff) diffSummary = "Outgoing patch unavailable.";
	const chip = tainted
		? { text: "after secret read", color: "warning" as Color }
		: d.stage === "script-changed"
			? { text: "script changed", color: "warning" as Color }
			: risk;
	return {
		tool: i.tool,
		folder: i.folder,
		tainted,
		title: tainted ? "wants to send data out" : i.tool === "bash" ? "wants to run" : `wants to ${i.tool}`,
		chip,
		parts,
		ssh,
		effects,
		reason: printable(tainted ? (taintNote ?? d.reason) : refusal ? `${reason} ${refusal}` : reason),
		onceLabel: tainted && isPush ? "Push once" : "Allow once",
		cantRemember: options.length || !plan.reason ? undefined : printable(plan.reason),
		options,
		whereLabels: { project: `this project  ${tilde(env.root, env)}`, global: "everywhere", session: "until pi exits" },
		details: { parsed, checks, saw: sawFromState(d.state, env, d.binaryPatch), probs: p ? { allow: p.allow ?? 0, ask: p.ask ?? 0, deny: p.deny ?? 0 } : undefined },
		taintNote,
		egressHost: tainted ? i.egressHost : undefined,
		diffSummary,
		diffLines: i.pushDiff?.lines ?? [],
		...(i.wallNote?.length ? { wallNote: i.wallNote.map(printable) } : {}),
		...(i.boxRefusal ? { boxRefusal: printable(`${i.boxRefusal[0].toUpperCase()}${i.boxRefusal.slice(1)}.`) } : {}),
		...(i.boxOnYes ? { boxNote: "Approving runs it in the sandbox." } : {}),
		...(scriptChange ? { scriptChange } : {}),
		...(scriptTarget ? { scriptTarget } : {}),
		...(scriptChangeLine ? { scriptChangeLine } : {}),
	};
}

// ---------------------------------------------------------------------------
// Ask state machine
// ---------------------------------------------------------------------------

export type AskResult =
	| { kind: "folder"; dir: TrustedDir }
	| { kind: "once" }
	| { kind: "save"; where: Where; what: What }
	| { kind: "save-script"; where: Where; what: "script-exact" | "script-args" }
	/** cancelled: the card was dismissed (Escape, no answer), not refused; blocked the same way, logged apart. */
	| { kind: "deny"; cancelled?: true }
	| { kind: "clear" }
	| { kind: "egress"; host: string };
export type View = "main" | "remember" | "details";

const PICKER_KEYS: ReadonlySet<string> = new Set(["enter", "escape", "up", "down", "left", "right", "tab", "shift+tab"]);
const ANSWER_KEYS: ReadonlySet<string> = new Set(["enter", "y", "n", "escape", "e"]);
const FOCUS_KEYS: ReadonlySet<string> = new Set(["left", "right", "tab", "shift+tab"]);

/** The button focus after a focus key, wrapping at both ends. */
function moveFocus(focus: number, k: string, n: number): number {
	return (focus + (k === "left" || k === "shift+tab" ? n - 1 : 1)) % n;
}

/** A button on the card's key row. Its id is the key that presses it and the region key a click sends. */
interface Button {
	id: string;
	label: string;
}

/** The ask card's buttons in focus order; Allow once comes first and has the focus when the card opens. */
function buttons(st: AskState): Button[] {
	const m = st.model;
	if (m.tainted)
		return [
			{ id: "y", label: m.onceLabel },
			...(m.egressHost ? [{ id: "s", label: `${m.egressHost} this session` }] : []),
			{ id: "d", label: "Show diff" },
			{ id: "n", label: "Deny" },
			{ id: "u", label: "Clear mark" },
			{ id: "e", label: "Details" },
		];
	const out = [{ id: "y", label: m.onceLabel }];
	if (st.sessionWhat() !== undefined) out.push({ id: "s", label: "This session" });
	if (m.folder) out.push({ id: "f", label: "Trust folder" });
	if (m.options.length) out.push({ id: "a", label: "Always…" });
	out.push({ id: "n", label: "Deny" }, { id: "e", label: "Details" });
	return out;
}

export class AskState {
	view: View = "main";
	col: 0 | 1 = 0;
	whereIdx = 0;
	whatIdx = 0;
	showDiff = false;
	/** Index into buttons(model) of the button Enter presses. */
	focus = 0;
	/** Region key under the mouse pointer (fullscreen mode only). */
	hover?: string;

	constructor(
		public model: AskModel,
		private defaults: Partial<Record<Where, What>> = {},
	) {
		this.whatIdx = this.whatIndexFor(this.wheres()[0]);
	}

	wheres(): Where[] {
		return WHERES.filter((w) => this.model.options.some((o) => o.where === w));
	}
	whats(where: Where | undefined): What[] {
		return WHATS.filter((w) => this.model.options.some((o) => o.where === where && o.what === w));
	}
	private whatIndexFor(where: Where | undefined): number {
		const d = where ? this.defaults[where] : undefined;
		return Math.max(0, d ? this.whats(where).indexOf(d) : 0);
	}
	selected(): Option | undefined {
		const where = this.wheres()[this.whereIdx];
		const what = this.whats(where)[this.whatIdx];
		return this.model.options.find((o) => o.where === where && o.what === what);
	}

	/** The WHAT that s saves for this session, when the card can save one. */
	sessionWhat(): What | undefined {
		const whats = this.whats("session");
		const what = this.defaults.session ?? whats[0];
		return what && whats.includes(what) ? what : undefined;
	}

	/**
	 * Whether the view on screen acts on k. The card treats any other key as text meant for something
	 * else, so a letter that does nothing here cannot sit quietly in front of an Enter that answers.
	 */
	reads(k: string): boolean {
		if (this.view === "remember") return PICKER_KEYS.has(k);
		if (ANSWER_KEYS.has(k) || FOCUS_KEYS.has(k)) return true;
		if (this.model.tainted) return k === "d" || k === "u" || (k === "s" && this.model.egressHost !== undefined);
		return (k === "f" && this.model.folder !== undefined) || (k === "s" && this.sessionWhat() !== undefined) || (k === "a" && this.wheres().length > 0);
	}

	/** key: "enter" | "escape" | "up" | "down" | "left" | "right" | "tab" | "shift+tab" | a printable char. */
	handle(k: string): AskResult | undefined {
		const m = this.model;
		if (!this.reads(k)) return undefined;
		if (this.view === "remember") {
			const wheres = this.wheres();
			if (k === "escape") this.view = "main";
			else if (k === "enter") {
				const o = this.selected();
				if (o) {
					if (o.kind === "script" && (o.what === "script-exact" || o.what === "script-args")) {
						return { kind: "save-script", where: o.where, what: o.what };
					}
					return { kind: "save", where: o.where, what: o.what };
				}
			} else if (FOCUS_KEYS.has(k)) this.col = this.col === 0 ? 1 : 0;
			else if (k === "up" || k === "down") {
				const d = k === "up" ? -1 : 1;
				if (this.col === 0) {
					this.whereIdx = Math.min(wheres.length - 1, Math.max(0, this.whereIdx + d));
					this.whatIdx = Math.min(this.whatIdx, this.whats(wheres[this.whereIdx]).length - 1);
				} else this.whatIdx = Math.min(this.whats(wheres[this.whereIdx]).length - 1, Math.max(0, this.whatIdx + d));
			}
			return undefined;
		}
		if (FOCUS_KEYS.has(k)) {
			this.focus = moveFocus(this.focus, k, buttons(this).length);
			return undefined;
		}
		if (k === "enter") return this.handle(buttons(this)[this.focus].id);
		if (k === "y") return { kind: "once" };
		if (k === "f" && m.folder) return { kind: "folder", dir: m.folder };
		if (k === "n") return { kind: "deny" };
		if (k === "escape") {
			if (this.view === "details") this.view = "main";
			else return { kind: "deny", cancelled: true };
			return undefined;
		}
		if (m.tainted) {
			if (k === "d") this.showDiff = !this.showDiff;
			else if (k === "u") return { kind: "clear" };
			else if (k === "s" && m.egressHost) return { kind: "egress", host: m.egressHost };
			else if (k === "e") this.view = this.view === "details" ? "main" : "details";
			return undefined;
		}
		if (k === "e") this.view = this.view === "details" ? "main" : "details";
		else if (k === "s") {
			const what = this.sessionWhat();
			if (what) {
				const o = this.model.options.find((x) => x.where === "session" && x.what === what);
				if (o?.kind === "script" && (what === "script-exact" || what === "script-args")) {
					return { kind: "save-script", where: "session", what };
				}
				return { kind: "save", where: "session", what };
			}
		} else if (k === "a") {
			this.view = "remember";
			this.col = 0;
		}
		return undefined;
	}

	/** A click on a region: "where:i" / "what:i" pick a row (the selected row saves), anything else is a key. */
	click(id: string): AskResult | undefined {
		const m = id.match(/^(where|what):(\d+)$/);
		if (!m) return this.handle(id);
		if (this.view !== "remember") return undefined;
		const i = Number(m[2]);
		const col = m[1] === "where" ? 0 : 1;
		this.col = col;
		if (i === (col === 0 ? this.whereIdx : this.whatIdx)) return this.handle("enter");
		if (col === 0) {
			this.whereIdx = i;
			this.whatIdx = Math.min(this.whatIdx, this.whats(this.wheres()[i]).length - 1);
		} else this.whatIdx = i;
		return undefined;
	}
}

// ---------------------------------------------------------------------------
// Ask renders
// ---------------------------------------------------------------------------

function header(t: ThemeLike, m: AskModel, right: string, width: number, title = m.title): string[] {
	const color: Color = m.tainted ? "warning" : "accent";
	return spread(`${t.bold(t.fg(color, "◆ pi-guard"))}  ${t.fg("text", title)}`, right, width);
}

function commandLines(t: ThemeLike, m: AskModel, width: number): string[] {
	const prompt = t.fg(m.tainted ? "warning" : "accent", m.tool === "bash" ? "$" : "›");
	if (m.ssh) {
		return [
			...wrap(`${prompt} ${t.bold(t.fg("text", m.ssh.source))}`, width),
			...m.ssh.scripts.flatMap((script) => wrap(t.fg("text", script), width, "  ")),
		];
	}
	const shown = m.parts.map((p) => (p.role === "needs" ? t.bold(t.fg("text", p.text)) : t.fg("dim", p.text))).join(t.fg("dim", " && "));
	return wrap(`${prompt} ${shown}`, width);
}

/** A key row whose focused button is filled and carries the ⏎ that presses it. */
function focusHints(t: ThemeLike, row: (Button & { cap?: string; color: Color })[], focus: number, hover: string | undefined): Hint[] {
	return row.map((b, i) => {
		const cap = b.cap ?? b.id;
		if (i === focus) return hint(t, hover, b.id, `⏎ ${cap}`, b.label, b.color);
		return { key: b.id, text: `  ${key(t, cap, b.label, false, hover === b.id)} ` };
	});
}

function actionKeys(t: ThemeLike, m: AskModel, st: AskState): Hint[] {
	const color: Color = m.tainted ? "warning" : "accent";
	return focusHints(t, buttons(st).map((b) => ({ ...b, color })), st.focus, st.hover);
}

export function renderMain(m: AskModel, st: AskState, width: number, t: ThemeLike, regions: Region[] = []): string[] {
	const color: Color = m.tainted ? "warning" : "accent";
	const out = [rule(width, t, color)];
	out.push(...header(t, m, t.fg(m.chip.color, `[${m.chip.text}]`), width));
	out.push("");
	out.push(...commandLines(t, m, width));
	if (!m.tainted) out.push(...wrap(t.fg("muted", m.effects), width, "  "));
	out.push("");
	out.push(...wrap(t.fg("text", m.reason), width));
	if (m.scriptChangeLine) out.push(...wrap(t.fg("warning", m.scriptChangeLine), width));
	for (const l of m.wallNote ?? []) out.push(...wrap(t.fg("warning", l), width));
	if (m.boxRefusal) out.push(...wrap(t.fg("warning", m.boxRefusal), width));
	if (m.boxNote) out.push(...wrap(t.fg("muted", m.boxNote), width));
	if (m.diffSummary) out.push(...wrap(t.fg("muted", m.diffSummary), width));
	if (m.tainted && st.showDiff) {
		out.push(...(m.diffLines.length ? m.diffLines.slice(0, 20) : ["(no diff available)"]).map((l) => truncateToWidth(t.fg("dim", `  ${l}`), width)));
	}
	if (m.cantRemember && !m.tainted) out.push(...wrap(t.fg("dim", `Can't remember this one: ${m.cantRemember}.`), width));
	out.push("");
	if (m.folder) out.push(...wrap(t.fg("text", folderScope(m.folder)), width));
	packHints(out, regions, actionKeys(t, m, st), width, " ");
	out.push(rule(width, t, color));
	return out;
}

export function renderRemember(m: AskModel, st: AskState, width: number, t: ThemeLike, regions: Region[] = []): string[] {
	const out = [rule(width, t, "accent")];
	out.push(...header(t, m, t.fg("dim", "step 2 of 2"), width, "always allow…"));
	out.push("");
	const wheres = st.wheres();
	const curWhere = wheres[st.whereIdx];
	const whats = st.whats(curWhere);
	const whereRows = wheres.map((w, i) => {
		const on = i === st.whereIdx;
		const cursor = on && st.col === 0 ? t.fg("accent", "▸ ") : "  ";
		const row = `${cursor}${on ? t.fg("accent", "●") : t.fg("dim", "○")} ${on ? t.fg("text", m.whereLabels[w]) : t.fg("muted", m.whereLabels[w])}`;
		return st.hover === `where:${i}` ? t.bg("selectedBg", row) : row;
	});
	const kind: Record<What, string> = {
		exact: "exact",
		args: "any args",
		wider: "wider",
		trust: "trust host",
		"script-exact": "script exact",
		"script-args": "script + args",
	};
	const whatRows = whats.map((w, i) => {
		const on = i === st.whatIdx;
		const o = m.options.find((x) => x.where === curWhere && x.what === w) as Option;
		const cursor = on && st.col === 1 ? t.fg("accent", "▸ ") : "  ";
		const row = `${cursor}${on ? t.fg("accent", "●") : t.fg("dim", "○")} ${on ? t.fg("text", o.label) : t.fg("muted", o.label)}  ${t.fg("dim", kind[w])}`;
		return st.hover === `what:${i}` ? t.bg("selectedBg", row) : row;
	});
	if (width >= 72) {
		const lw = Math.floor(width / 2) - 1;
		out.push(cell(t.fg("dim", "WHERE"), lw) + "  " + t.fg("dim", "WHAT"));
		for (let i = 0; i < Math.max(whereRows.length, whatRows.length); i++) {
			if (whereRows[i] !== undefined) regions.push({ row: out.length, x0: 0, x1: lw, key: `where:${i}` });
			if (whatRows[i] !== undefined) regions.push({ row: out.length, x0: lw + 2, x1: width, key: `what:${i}` });
			out.push(truncateToWidth(cell(whereRows[i] ?? "", lw) + "  " + (whatRows[i] ?? ""), width));
		}
	} else {
		const rows = (label: string, list: string[], id: string) => {
			out.push(t.fg("dim", label));
			list.forEach((r, i) => {
				regions.push({ row: out.length, x0: 0, x1: width, key: `${id}:${i}` });
				out.push(truncateToWidth(r, width));
			});
		};
		rows("WHERE", whereRows, "where");
		rows("WHAT", whatRows, "what");
	}
	out.push("");
	const o = st.selected();
	if (o) {
		const lab = (s: string) => t.fg("dim", s.padEnd(11));
		out.push(...wrap(`${lab("rule")}${t.fg("text", o.rule)}`, width));
		if (o.covers.length) out.push(...wrap(`${lab("covers")}${o.covers.map((c) => `${t.fg("success", "✓")} ${c}`).join("   ")}`, width));
		if (o.asks.length) out.push(...wrap(`${lab("still asks")}${o.asks.map((c) => `${t.fg("warning", "?")} ${c}`).join("   ")}`, width));
		out.push(...wrap(o.check.ok ? `${t.fg("success", "✓")} ${t.fg("muted", o.check.text)}` : `${t.fg("warning", "!")} ${t.fg("warning", o.check.text)}`, width));
		if (o.note) out.push(...wrap(t.fg("muted", o.note), width));
	}
	out.push("");
	const h = (id: string | undefined, k: string, label: string, primary: false | Color = false) => hint(t, st.hover, id, k, label, primary);
	packHints(out, regions, [h("enter", "⏎", "Save & allow", "accent"), h(undefined, "←→", "where / what"), h(undefined, "↑↓", "choose"), h("escape", "esc", "back")], width);
	out.push(rule(width, t, "accent"));
	return out;
}

function bar(v: number, n = 10): string {
	const k = Math.round(Math.max(0, Math.min(1, v)) * n);
	return "█".repeat(k) + "░".repeat(n - k);
}

export function renderDetails(m: AskModel, st: AskState, width: number, t: ThemeLike, regions: Region[] = []): string[] {
	const color: Color = m.tainted ? "warning" : "accent";
	const out = [rule(width, t, color)];
	const cmd = m.ssh ? "" : " " + t.fg("dim", `· ${truncateToWidth(m.parts.map((p) => p.text).join(" && "), Math.max(10, width - 40))}`);
	const close = st.hover === "e" ? t.bold(t.fg("accent", "e to close")) : t.fg("dim", "e to close");
	const head = spread(`${t.bold(t.fg(color, "◆ pi-guard"))}  ${t.fg("text", "details")}${cmd}`, close, width);
	const x0 = head.length === 1 ? width - visibleWidth(close) : 0;
	regions.push({ row: out.length + head.length - 1, x0, x1: Math.min(width, x0 + visibleWidth(close)), key: "e" });
	out.push(...head);
	if (m.ssh) out.push("", ...commandLines(t, m, width));
	const sec = (s: string) => out.push("", t.fg("dim", s));
	if (m.details.parsed.length) {
		sec("PARSED");
		m.details.parsed.forEach((p, i) => {
			const role = p.role === "needs OK" ? t.fg("warning", p.role) : t.fg("dim", p.role);
			out.push(...spread(`  ${t.fg("dim", String(i + 1))} ${p.role === "sets dir" ? t.fg("dim", p.text) : t.fg("text", p.text)}`, role, width));
			if (p.effects) out.push(...wrap(t.fg("muted", `effects: ${p.effects}`), width, "    "));
		});
	}
	sec("CHECKS");
	for (const c of m.details.checks) {
		out.push(...wrap(`${t.fg(c.color, c.mark)} ${t.fg("text", c.text)}`, width, "  "));
		for (const s of c.sub ?? []) out.push(...wrap(t.fg("muted", s), width, "      "));
	}
	sec("WHAT JEV SAW");
	if (m.details.saw.length) for (const [k, v] of m.details.saw) out.push(...wrap(`${t.fg("dim", k.padEnd(10))} ${t.fg("text", v)}`, width, "  "));
	else out.push(...wrap(t.fg("muted", "Jev was not asked about this call."), width, "  "));
	if (m.details.probs) {
		sec("JEV ANSWER");
		const p = m.details.probs;
		const items = [
			`${t.fg("success", "allow")} ${p.allow.toFixed(2)} ${t.fg("success", bar(p.allow))}`,
			`${t.fg("warning", "ask")} ${p.ask.toFixed(2)} ${t.fg("warning", bar(p.ask))}`,
			`${t.fg("error", "deny")} ${p.deny.toFixed(2)} ${t.fg("error", bar(p.deny))}`,
		];
		out.push(...pack(items, width - 2).map((l) => `  ${l}`));
	}
	out.push("");
	if (m.folder) out.push(...wrap(t.fg("text", folderScope(m.folder)), width));
	packHints(out, regions, actionKeys(t, m, st), width, " ");
	out.push(rule(width, t, color));
	return out;
}

/** The current ask view with its click regions. */
export function askScreen(m: AskModel, st: AskState, width: number, t: ThemeLike): Screen {
	const regions: Region[] = [];
	const render = st.view === "remember" ? renderRemember : st.view === "details" ? renderDetails : renderMain;
	const lines = render(m, st, width, t, regions).map((l) => truncateToWidth(l, width));
	return { lines, regions };
}

export function renderAsk(m: AskModel, st: AskState, width: number, t: ThemeLike): string[] {
	return askScreen(m, st, width, t).lines;
}

// ---------------------------------------------------------------------------
// Footer status and transcript tags
// ---------------------------------------------------------------------------

const OFF_BUTTONS = [
	{ id: "y", label: "Turn off", color: "warning" },
	{ id: "n", cap: "n/esc", label: "Keep on", color: "accent" },
] as const;

/** The /guard off confirmation. Enter presses the focused button; focus starts on Keep on. */
export class OffState {
	hover?: string;
	focus = 1;
	/** The card has one view, so it always reads the same keys. */
	reads(k: string): boolean {
		return k === "y" || k === "n" || k === "escape" || k === "enter" || FOCUS_KEYS.has(k);
	}
	handle(k: string): boolean | undefined {
		if (FOCUS_KEYS.has(k)) {
			this.focus = moveFocus(this.focus, k, OFF_BUTTONS.length);
			return undefined;
		}
		if (k === "enter") return this.handle(OFF_BUTTONS[this.focus].id);
		if (k === "y") return true;
		if (k === "n" || k === "escape") return false;
		return undefined;
	}
	click(id: string): boolean | undefined {
		return this.handle(id);
	}
}

export function offScreen(st: OffState, width: number, t: ThemeLike): Screen {
	const regions: Region[] = [];
	const out = [rule(width, t, "warning")];
	out.push(...wrap(`${t.bold(t.fg("warning", "◆ pi-guard"))}  ${t.fg("text", "turn off for this session?")}`, width));
	out.push("");
	out.push(...wrap(t.fg("text", "Until /guard on or a new session, calls run without asking. A call that names a download program (curl, wget, git pull, npm install) still goes through the guard. Hard rules and your deny rules still block."), width));
	out.push("");
	packHints(out, regions, focusHints(t, [...OFF_BUTTONS], st.focus, st.hover), width, " ");
	out.push(rule(width, t, "warning"));
	return { lines: out, regions };
}

// ---------------------------------------------------------------------------
// Wall card (spec §13): a boxed run hit a wall on a code-bearing or git control path
// ---------------------------------------------------------------------------

/** cancel: dismissed without an answer; blocked like deny, logged apart. */
export type WallChoice = "once" | "always" | "deny" | "cancel";

export interface WallInput {
	command: string;
	targets: WallTarget[];
	checkpointId?: string;
	/** The user's earlier answers in this project, per kind. */
	history: { kind: string; allows: number; denies: number }[];
	env: Env;
}

export interface WallModel {
	title: string;
	/** The command's lines, each made printable. */
	command: string[];
	others: string[];
	checkpointLine?: string;
	historyLines: string[];
	/** How many paths the card is about. */
	paths: number;
	focus: "once" | "always";
	/** False when a target is a git hook or git config: code git runs is never granted for good, each run asks. */
	always: boolean;
	/** T22: why there is no Always when it is not the git rule (Seatbelt: a card never writes a standing answer). */
	noAlways?: string;
}

/** Wall kinds that never get Always: git runs what they hold on later, unboxed calls. */
const NEVER_ALWAYS = new Set([".git/hooks", ".git/config"]);

const times = (n: number) => `${n} time${n === 1 ? "" : "s"}`;

/** The kinds of the boundary that stay empty until T23..T25, in view order. */
const REACH = ["hosts", "ports", "sockets", "machines", "doors", "jobs", "tools"] as const;

/** SPEC-boundary V36: the boundary view, at session start and on /guard boundary. Built from the Boundary only. */
export function boundaryLines(b: Boundary): string[] {
	const out = ["pi-guard boundary for this session"];
	if (!b.folders.length) out.push("may change: no folder (pi started outside a repo); the first write to each repo will ask");
	else {
		out.push("may change:");
		for (const f of b.folders) out.push(`  ${printable(f.path)} (${f.undo ? "undo" : "no undo"}${f.from === "start" ? "" : `, ${f.from} answer`})`);
	}
	out.push(`exact protected paths: ${b.exact.length ? b.exact.map(printable).join(", ") : "none"}`);
	out.push("reads: everything except the hidden list");
	const paths = (n: number) => `${n} path${n === 1 ? "" : "s"}`;
	out.push(`never written: ${paths(b.never.written.length)}; never read: ${paths(b.never.read.length)}`);
	out.push(b.off ? "outside the box: everything (/guard off: on)" : b.boxOff ? `outside the box: every call (${b.boxOff})` : b.doorJobs?.length ? `outside the box: door jobs ${b.doorJobs.map(printable).join(", ")}` : "outside the box: nothing");
	if (b.jobsOff !== undefined) out.push(`jobs: off (${printable(b.jobsOff)})`);
	const empty = REACH.filter((k) => !b[k].length && !(k === "jobs" && b.jobsOff !== undefined));
	// V36 (T23 P2.5): an admitted tool runs in pi's process, outside the box.
	for (const k of REACH) if (b[k].length) out.push(`${k === "tools" ? "tools outside the box" : k}: ${b[k].map(printable).join(", ")}`);
	if (empty.length) out.push(`${empty.join(", ")}: none`);
	return out;
}

/** What /guard admit <tool> shows (I.admit, V31, T23 P2.5). */
export interface AdmitView {
	name: string;
	info: ToolIdentity | undefined;
	/** The real path of the file pi records, when it resolves. */
	real?: string;
	admission: Admission;
	agentDir: string;
	configFile: string;
}

/** The line every /guard admit <tool> ends with until a confirm step typed input cannot pass exists (P1.4). */
export const admitNotYet = (name: string) => `/guard admit ${printable(name)} is not available yet: needs a confirm step typed input cannot pass. Nothing was written.`;

/**
 * /guard admit <tool>: the facts pi records (every one an entry must match), the code they name, the two roles, and the
 * settings entry it would write. Extension-supplied strings go through printable.
 */
export function admitLines(v: AdmitView): string[] {
	const s = v.info?.sourceInfo ?? {};
	const fact = (x: string | undefined) => (x === undefined ? "none" : printable(x));
	const now = v.admission.kind === "admit" ? "admitted (plain)" : v.admission.kind === "gate" ? "admitted (gated)" : "refused";
	const e = admitEntryFor(v.name, v.info, v.agentDir);
	return [
		`pi-guard admit: ${printable(v.name)}`,
		"pi records for it (an entry must match every one):",
		`  source: ${fact(s.source)}`,
		`  scope: ${fact(s.scope)}`,
		`  origin: ${fact(s.origin)}`,
		`  path: ${fact(s.path)}`,
		`  code: ${v.real === undefined ? "not found on disk" : printable(v.real)} (read it before you admit the tool)`,
		`now: ${now}`,
		"roles:",
		"  plain: the tool runs in pi's process with no check, outside the box; for any tool but bash, edit and write",
		"  gated: the same decide, gate, box and record path as pi's own bash, edit or write; only for those names",
		...("entry" in e ? [`the entry it would add to the admit key of ${printable(v.configFile)}:`, `  ${printable(JSON.stringify(e.entry))}`] : [printable(e.why)]),
		admitNotYet(v.name),
	];
}

/** /guard admit alone: the tools admitted besides pi's own, and how many settings entries are parsed but not read. */
export function admitListLines(tools: readonly string[], unread: number, configFile: string): string[] {
	return [
		"pi-guard admit: admitted tools",
		"  pi's own: read, grep, find, ls (plain); bash, edit, write (gated)",
		...(tools.length ? tools.map((t) => `  ${printable(t)}`) : ["  no other tool is admitted"]),
		...(unread ? [`${unread} admit ${unread === 1 ? "entry" : "entries"} in ${printable(configFile)} ${unread === 1 ? "is" : "are"} parsed but not used: an entry changes only by /guard admit, which waits for a confirm step`] : []),
		"/guard admit <tool> shows what pi records about a loaded tool.",
	];
}

/** /guard admit <name> for a name pi's registry does not list. */
export const admitUnknownLine = (name: string) => `pi-guard: no tool named ${printable(name)} is loaded`;

/** One item of /guard keep's list: a folder or exact path the session's cards granted; standing: why it may not be kept, or none. */
export interface KeepItem {
	/** T23 P2.2: machine (ssh to it for the session) and door call (one exact built-in call) too; P2.3: a plain door call and the helper, once. */
	kind: "folder" | "protected" | "machine" | "door call" | "helper" | "socket";
	path: string;
	scopes: ("once" | "session")[];
	notStanding?: string;
}

/** SPEC-boundary I.keep (T22, P1.4): /guard keep alone. What the session's cards granted, numbered; start folders are not listed. */
export function keepLines(items: readonly KeepItem[]): string[] {
	if (!items.length) return ["pi-guard keep: no card granted anything this session (the folders it started in are in the boundary already)."];
	return [
		"pi-guard keep: what cards granted this session",
		...items.map((x, i) => `  ${i + 1}. ${x.kind === "protected" ? "exact path" : x.kind} ${printable(x.path)} (${x.scopes.join(", ")}); standing: ${x.notStanding ? `no, ${x.notStanding}` : "allowed"}`),
		"/guard keep <n> is not available yet: needs a confirm step typed input cannot pass.",
	];
}

/**
 * SPEC-boundary I.boundary: the boundary as system-prompt text. Built from the Boundary only (V36). Paths go through
 * printable, so a newline or control in a folder name cannot add lines to the prompt.
 */
/** T24 (D3, V36, Review Focus 5): the boundary prompt's jobs line. */
/** Review C1 L1: the forms the jobs line offers (each a job by jobFormWhy) and the ones it names as refused (D4, G1 F1). */
export const JOB_PROMPT_FORMS = ["X &", "nohup X &"] as const;
export const JOB_PROMPT_REFUSED = ["setsid X", "daemonize X"] as const;
export function jobsPromptLine(on: boolean, why?: string): string {
	return on
		? `Jobs: a command ending in & (${JOB_PROMPT_FORMS.join(", ")}) runs in the sandbox as a job; it is listed and stopped when the session ends. Redirect its output to a file. ${JOB_PROMPT_REFUSED.join(" and ")} stay refused. A program that must keep running outside the sandbox starts with \`guard-door --job <program> <args>\`: the owner is asked each time; it is listed and stopped when the session ends.`
		: `Jobs: off (${printable(why ?? "")}): commands that leave a process running are refused.`;
}

export function boundaryPrompt(b: Boundary): string {
	const where = b.folders.length
		? `This session may change files only in: ${b.folders.map((f) => printable(f.path)).join(", ")}.`
		: "This session may change no folder yet; the first write to each repo asks the owner.";
	const exact = b.exact.length ? ` It may also change these exact protected paths: ${b.exact.map(printable).join(", ")}.` : "";
	// As the /guard off notice says: paused, some calls still go through the guard.
	const off = b.off
		? " pi-guard is paused (/guard off): calls run without asking, except ones that may fetch code, ssh or copies to a host the owner has not trusted, secret reads and writes to startup files; hard rules and the owner's deny rules still block."
		: b.boxOff
			? ` No call runs in the sandbox this session (${b.boxOff}).`
			: "";
	// T23 (I.door): a ready door is named, with the client the box calls it through.
	const doors = b.doors.length && !b.off && !b.boxOff && !b.doors.some((d) => d.startsWith("off") || d.endsWith(": starting")) ? ` Doors to this machine outside the sandbox: ${b.doors.join(", ")}; ps, pgrep, ssh and git reach it through \`guard-door <program> <args>\` (already first on PATH), and the owner is asked (a local git runs in the sandbox; scp and rsync to another machine go as their own command). herdr (first on PATH too) and any other program that must run on this machine go through \`guard-door <program> <args>\`: the owner is asked for each call.` : "";
	// T24 (D3, V36): whether a command that leaves a process running runs as a job, from the boundary value only.
	const jobs = b.jobsOff !== undefined ? ` ${jobsPromptLine(false, b.jobsOff)}` : b.jobsOn ? ` ${jobsPromptLine(true)}` : "";
	return `pi-guard session boundary: ${where}${exact} Reads: everything except the hidden list.${off}${doors}${jobs} When a task needs something outside the boundary, try the command anyway.${b.off ? "" : " The system enforces the boundary."} If the owner is asked, the owner's answer will be told to you.`;
}

export function buildWallModel(i: WallInput): WallModel {
	const [first, ...rest] = i.targets;
	const seen = (kind: string) => i.history.find((h) => h.kind === kind) ?? { allows: 0, denies: 0 };
	const always = !i.targets.some((r) => NEVER_ALWAYS.has(r.kind));
	return {
		title: printable(`The sandboxed run tried to ${first.op} ${first.path}`),
		command: i.command.split("\n").map((l) => printable(l.replace(/\t/g, "  "))),
		others: rest.map((r) => printable(`also ${r.op} ${r.path}`)),
		checkpointLine: i.checkpointId ? `checkpoint ${i.checkpointId.slice(0, 8)} was taken before the sandboxed attempt; /guard rollback undoes it` : undefined,
		historyLines: i.history.filter((h) => h.allows || h.denies).map((h) => printable(`You allowed ${h.kind} in this project ${times(h.allows)}, denied ${times(h.denies)}.`)),
		paths: i.targets.length,
		focus: always && i.targets.every((r) => wallFocus(seen(r.kind)) === "always") ? "always" : "once",
		always,
	};
}

/** Lines of a multi-line command the wall card shows after its first. */
const WALL_COMMAND_LINES = 8;

const WALL_BUTTONS = [
	{ id: "y", label: "Allow in the box once", color: "accent" },
	{ id: "a", label: "Always in this project", color: "accent" },
	{ id: "n", cap: "n/esc", label: "Deny", color: "accent" },
] as const;

/** The wall card: Enter presses the focused button; focus starts where wallFocus put it. Without always, there is no Always button. */
export class WallState {
	hover?: string;
	focus: number;
	readonly buttons: (typeof WALL_BUTTONS)[number][];
	readonly always: boolean;
	constructor(focus: "once" | "always" = "once", always = true) {
		this.always = always;
		this.buttons = WALL_BUTTONS.filter((b) => always || b.id !== "a");
		this.focus = focus === "always" && always ? 1 : 0;
	}
	reads(k: string): boolean {
		return k === "y" || (k === "a" && this.always) || k === "n" || k === "escape" || k === "enter" || FOCUS_KEYS.has(k);
	}
	handle(k: string): WallChoice | undefined {
		if (FOCUS_KEYS.has(k)) {
			this.focus = moveFocus(this.focus, k, this.buttons.length);
			return undefined;
		}
		if (k === "enter") return this.handle(this.buttons[this.focus].id);
		if (k === "y") return "once";
		if (k === "a") return this.always ? "always" : undefined;
		if (k === "n") return "deny";
		if (k === "escape") return "cancel";
		return undefined;
	}
	click(id: string): WallChoice | undefined {
		return this.handle(id);
	}
}

export function wallScreen(m: WallModel, st: WallState, width: number, t: ThemeLike): Screen {
	const regions: Region[] = [];
	const out = [rule(width, t, "warning")];
	out.push(...wrap(`${t.bold(t.fg("warning", "◆ pi-guard"))}  ${t.fg("text", m.title)}`, width));
	out.push("");
	const [head, ...more] = m.command;
	out.push(...wrap(`${t.fg("accent", "$")} ${t.bold(t.fg("text", head))}`, width));
	for (const l of more.slice(0, WALL_COMMAND_LINES)) out.push(...wrap(t.bold(t.fg("text", l)), width, "  "));
	if (more.length > WALL_COMMAND_LINES) out.push(...wrap(t.fg("dim", `… ${more.length - WALL_COMMAND_LINES} more lines`), width, "  "));
	for (const o of m.others) out.push(...wrap(t.fg("text", o), width, "  "));
	out.push("");
	const which = m.paths === 1 ? "this path" : `these ${m.paths} paths`;
	const always = m.always ? ` Always saves ${m.paths === 1 ? "it" : "them"} for this project.` : ` ${m.noAlways ?? "Git hooks and git config are never saved: each run asks."}`;
	out.push(...wrap(t.fg("text", `Allow in the box reruns the same command in the sandbox and also lets it write ${which}.${always}`), width));
	if (m.checkpointLine) out.push(...wrap(t.fg("muted", m.checkpointLine), width));
	for (const h of m.historyLines) out.push(...wrap(t.fg("dim", h), width));
	out.push("");
	packHints(out, regions, focusHints(t, [...st.buttons], st.focus, st.hover), width, " ");
	out.push(rule(width, t, "warning"));
	return { lines: out.map((l) => truncateToWidth(l, width)), regions };
}

// ---------------------------------------------------------------------------
// Folder card (SPEC-boundary I.wall, T22): shown at a boxed run's tool_result, one per refused thing
// ---------------------------------------------------------------------------

/** offer: which of the card's folders the answer picks (0: the folder holding the path, 1: one step wider). */
export type FolderChoice = { answer: "no" | "once" | "session"; offer: number };

export interface FolderCardModel {
	title: string;
	command: string[];
	lines: string[];
	/** The folders offered, or the one exact path. */
	offers: string[];
	/** Git hooks and config: No and Once only. */
	onceOnly: boolean;
}

/** SPEC-boundary I.wall (T22): the card for one refused thing. What was refused, what an answer adds, undo or no undo. */
export function buildFolderCard(ask: WallAsk, command: string): FolderCardModel {
	const folder = ask.kind === "folder";
	const offers = folder ? ask.offers : [ask.path];
	const lines = [
		printable(`The box refused a write to ${ask.refused}.`),
		folder
			? printable(`An answer lets boxed runs write the folder ${offers[0]}${offers.length > 1 ? ` (or the wider ${offers[1]})` : ""}; This session also lets the edit and write tools change files there.`)
			: printable(`An answer lets this session's boxed runs write the exact path ${ask.path}.`),
		ask.undo
			? "A checkpoint was taken before the run: /guard rollback undoes changes there."
			: "No undo: a folder outside the session's repos; pi-guard cannot undo changes there, and the never lists have gaps.",
		"The rest of the command stays in the box. Once: the next boxed run only. This session: until the session ends.",
	];
	if (ask.kind === "protected" && ask.onceOnly) lines.push("Git hooks and git config: each run asks, never for the session.");
	return {
		title: printable(folder ? `The sandboxed run needs a folder outside the session: ${offers[0]}` : `The sandboxed run needs a protected path: ${ask.path}`),
		command: command.split("\n").map((l) => printable(l.replace(/\t/g, "  "))),
		lines,
		offers,
		onceOnly: ask.kind === "protected" && ask.onceOnly === true,
	};
}

/**
 * The folder card's buttons: Once, This session (each offer), No. Enter presses the focused one; Esc closes the card with
 * no answer (V28: cancelled is not refused; Gemini review of P1.3, finding 9).
 */
/** T23 (I.door, I.wall, V27): what a door card says about the helper. */
/**
 * One argv word as a shell would need it typed: bare when plain, else single-quoted (the card shows word boundaries). Review
 * P2.3 #6: a word holding a control character (a real newline or tab) is shown as $'...' with its escapes, and its own
 * backslashes and quotes escaped, so it never reads like a word that holds a typed backslash.
 */
export const shellWord = (w: string) => {
	if (/^[A-Za-z0-9_./:=@%+,-]+$/.test(w)) return w;
	if (!/\p{Cc}/u.test(w)) return `'${w.replace(/'/g, "'\\''")}'`;
	const named: Record<string, string> = { "\n": "\\n", "\t": "\\t", "\r": "\\r" };
	const body = w.replace(/[\\']/g, (c) => `\\${c}`).replace(/\p{Cc}/gu, (c) => named[c] ?? `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`);
	return `$'${body}'`;
};

export const HELPER_CARD_TEXT = "pi-guard lists every process on this machine for the box; the output shows other programs' arguments";

/**
 * SPEC-boundary I.door, I.wall (T23, Open question 6): a door card is a folder card's machinery with Once and No (the
 * helper asks once, I.keep): one question about one door call, shown while the boxed process waits at the socket.
 */
export function doorCardModel(
	card: { door: "helper" | "builtin" | "plain" | "door-job"; program: string; argv: readonly string[]; offers?: readonly ("once" | "session" | "machine")[]; machine?: string; note?: string; key?: string; cwd?: string },
	command: string,
	push?: { commits: number; files: string[]; lines: string[]; secretFound?: boolean; binary?: boolean },
): FolderCardModel {
	if (card.door === "builtin") return builtinCardModel(card, command, push);
	if (card.door === "door-job") return doorJobCardModel(card, command);
	const helper = card.door === "helper";
	const lines = helper
		? [
				`${HELPER_CARD_TEXT}.`,
				printable(`It runs the fixed command ${card.program} -axww on the host; the call's own args (${card.argv.slice(1).join(" ") || "none"}) only filter its rows.`),
				"The rest of the command stays in the box. Once: this call only. No: refused for this session.",
			]
		: [
				// P2.3 (I.door, V25 give-up 7): the argv exactly as it will run, each word quoted, and the program as resolved.
				printable(`It runs ${card.program} on this machine, outside the box, with exactly these words:`),
				printable(`  ${card.argv.map(shellWord).join(" ")}`),
				"pi-guard does not know what this program does with its arguments.",
				...(card.note ? [printable(`Careful: ${card.note}.`)] : []),
				"Once: this call only. No: refused for this session.",
			];
	return {
		title: printable(helper ? `A sandboxed command asks for the process list (${card.argv[0]})` : `A sandboxed command asks to run ${card.argv[0]} outside the box`),
		command: command.split("\n").map((l) => printable(l.replace(/\t/g, "  "))),
		lines,
		offers: [],
		onceOnly: true,
	};
}

/**
 * SPEC-boundary I.job, I.keep (T24 P3.2): the door-job card, every time: the exact argv, that it runs outside the sandbox
 * until the session ends with no wall but its own control file, and that pi-guard can stop it. Once or No; no session
 * answer and nothing /guard keep may keep.
 */
export function doorJobCardModel(card: { program: string; argv: readonly string[] }, command: string): FolderCardModel {
	return {
		title: printable(`A sandboxed command asks to start ${card.argv[0]} as a job outside the box`),
		command: command.split("\n").map((l) => printable(l.replace(/\t/g, "  "))),
		lines: [
			printable(`It starts ${card.program} on this machine with exactly these words:`),
			printable(`  ${card.argv.map(shellWord).join(" ")}`),
			"It runs outside the sandbox until the session ends, with no wall but its own control file; pi-guard can stop it (/guard jobs, /guard stop).",
			"pi-guard does not know what this program does with its arguments.",
			"Once: start it now. No: refused for this session. A door job asks every time.",
		],
		offers: [],
		onceOnly: true,
	};
}

/**
 * SPEC-boundary I.door, I.keep, V20, V27 (T23 P2.2): the built-in door card. ssh: Once, This session (the exact call), This
 * session: put the host in the task (ssh to it for the session); git fetch and ls-remote: Once, This session (the exact
 * call); push: Once only, with today's push review (V27); an ssh script pi-guard cannot read: Once only.
 */
export function builtinCardModel(
	card: { program: string; argv: readonly string[]; offers?: readonly ("once" | "session" | "machine")[]; machine?: string; note?: string; key?: string; cwd?: string },
	command: string,
	push?: { commits: number; files: string[]; lines: string[]; secretFound?: boolean; binary?: boolean },
): FolderCardModel {
	const offers = card.offers ?? ["once"];
	const session = offers.includes("session");
	const machine = offers.includes("machine") && card.machine !== undefined;
	const isPush = card.key === "push";
	const lines = [printable(`It runs ${[card.program, ...card.argv.slice(1)].join(" ")} on this machine, outside the box, with your ssh agent.`)];
	// Review P2.2 F11: git runs in its repo; the card names the folder its answer is for.
	if (card.cwd) lines.push(printable(`In ${card.cwd}.`));
	if (card.note) lines.push(printable(`Careful: ${card.note}.`));
	if (isPush) {
		lines.push(push ? printable(`It pushes ${push.commits} commit${push.commits === 1 ? "" : "s"} touching ${push.files.length} file${push.files.length === 1 ? "" : "s"}${push.secretFound ? " (a secret-looking value is in the patch)" : ""}${push.binary ? " (binary changes)" : ""}.`) : "pi-guard could not list the commits it pushes.");
		for (const l of push?.lines ?? []) lines.push(printable(`  ${l}`));
		lines.push("A push asks every time. Once: this push only. No: refused for this session.");
	} else
		lines.push(
			[
				"Once: this call only.",
				session ? "This session: this exact call, until the session ends." : "",
				machine ? printable(`Put ${card.machine} in the task: ssh to ${card.machine} runs without asking until the session ends (never scp, rsync or a push).`) : "",
				"No: refused for this session.",
			]
				.filter(Boolean)
				.join(" "),
		);
	return {
		title: printable(isPush ? `A sandboxed command asks to push: ${card.argv.join(" ")}` : `A sandboxed command asks to run ${card.argv.join(" ")} outside the box`),
		command: command.split("\n").map((l) => printable(l.replace(/\t/g, "  "))),
		lines,
		offers: session ? ["the exact call", ...(machine ? [`put ${card.machine} in the task`] : [])] : [],
		onceOnly: !session,
	};
}

export class FolderCardState {
	hover?: string;
	focus = 0;
	readonly buttons: { id: string; cap?: string; label: string; color: "accent" }[];
	constructor(m: FolderCardModel) {
		this.buttons = [
			{ id: "y", label: "Once", color: "accent" },
			...(m.onceOnly ? [] : [{ id: "s", label: "This session", color: "accent" as const }]),
			...(m.onceOnly || m.offers.length < 2 ? [] : [{ id: "w", label: `This session: ${printable(m.offers[1])}`, color: "accent" as const }]),
			{ id: "n", label: "No", color: "accent" },
		];
	}
	reads(k: string): boolean {
		return this.buttons.some((b) => b.id === k) || k === "escape" || k === "enter" || FOCUS_KEYS.has(k);
	}
	handle(k: string): FolderChoice | "aborted" | undefined {
		if (FOCUS_KEYS.has(k)) {
			this.focus = moveFocus(this.focus, k, this.buttons.length);
			return undefined;
		}
		if (k === "enter") return this.handle(this.buttons[this.focus].id);
		if (k === "escape") return "aborted";
		if (!this.buttons.some((b) => b.id === k)) return undefined;
		if (k === "y") return { answer: "once", offer: 0 };
		if (k === "s") return { answer: "session", offer: 0 };
		if (k === "w") return { answer: "session", offer: 1 };
		return { answer: "no", offer: 0 };
	}
	click(id: string): FolderChoice | "aborted" | undefined {
		return this.handle(id);
	}
}

/** The door card's screen: the folder card's (Once, No). */
export const doorCardScreen = (m: FolderCardModel, st: FolderCardState, width: number, t: ThemeLike): Screen => folderCardScreen(m, st, width, t);

export function folderCardScreen(m: Pick<FolderCardModel, "title" | "command" | "lines">, st: Pick<FolderCardState, "buttons" | "focus" | "hover">, width: number, t: ThemeLike): Screen {
	const regions: Region[] = [];
	const out = [rule(width, t, "warning")];
	out.push(...wrap(`${t.bold(t.fg("warning", "◆ pi-guard"))}  ${t.fg("text", m.title)}`, width));
	out.push("");
	const [head, ...more] = m.command;
	out.push(...wrap(`${t.fg("accent", "$")} ${t.bold(t.fg("text", head ?? ""))}`, width));
	for (const l of more.slice(0, WALL_COMMAND_LINES)) out.push(...wrap(t.bold(t.fg("text", l)), width, "  "));
	if (more.length > WALL_COMMAND_LINES) out.push(...wrap(t.fg("dim", `… ${more.length - WALL_COMMAND_LINES} more lines`), width, "  "));
	out.push("");
	for (const l of m.lines) out.push(...wrap(t.fg("text", l), width));
	out.push("");
	packHints(out, regions, focusHints(t, [...st.buttons], st.focus, st.hover), width, " ");
	out.push(rule(width, t, "warning"));
	return { lines: out.map((l) => truncateToWidth(l, width)), regions };
}

// ---------------------------------------------------------------------------
// Socket card (SPEC-boundary I.door, I.wall, V20, V21, T23 P2.4): a refused connect to a unix socket, at the run's tool_result
// ---------------------------------------------------------------------------

/** session: the box may talk to the socket for the session; door: the dialing program asks at a plain door each call. */
export type SocketChoice = "session" | "door" | "no";

export interface SocketCardModel {
	title: string;
	command: string[];
	lines: string[];
	/** This session is offered (not a door-only socket). */
	session: boolean;
	/** The program "door per call" would run, when offered. */
	door?: string;
}

/**
 * Codex P2.4 #8: a path shown reversibly: as is when plain, else in double quotes with its own backslashes and quotes
 * escaped and every control, format or separator character as an escape (a tab never reads like a typed backslash-t).
 */
export function pathShown(p: string): string {
	if (!/[\\"\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(p)) return p;
	return `"${printable(p.replace(/[\\"]/g, (c) => `\\${c}`))}"`;
}

/** SPEC-boundary I.door, I.wall (T23 P2.4): the socket card: This session (one socket path), Door per call, No. No Once. */
export function buildSocketCard(ask0: { path: string; session: boolean; doorOnly?: string; door?: string }, command: string): SocketCardModel {
	const ask = { ...ask0, path: pathShown(ask0.path) };
	const lines = [
		printable(`The box refused a connect to the unix socket ${ask.path}.`),
		...(ask.session
			? [printable(`This session: the box may talk to ${ask.path} for this session: this trusts the whole service behind it.`)]
			: [printable(`${ask.path} is ${ask.doorOnly ?? "a socket only a door may reach"}: the box never talks to it directly.`)]),
		...(ask.door
			? [printable(`Door per call: run ${ask.door} at a door, asked each call (called by name; run by its full path it stays in the box).`)]
			: []),
		"No: refused for this session. A card never saves an answer for good.",
	];
	return {
		title: printable(`The sandboxed run tried to talk to a unix socket: ${ask.path}`),
		command: command.split("\n").map((l) => printable(l.replace(/\t/g, "  "))),
		lines,
		session: ask.session,
		...(ask.door ? { door: ask.door } : {}),
	};
}

/** The socket card's buttons: This session (when offered), Door per call (when offered), No. Esc closes it with no answer (V28). */
export class SocketCardState {
	hover?: string;
	focus = 0;
	readonly buttons: { id: string; cap?: string; label: string; color: "accent" }[];
	constructor(m: SocketCardModel) {
		this.buttons = [
			...(m.session ? [{ id: "s", label: "This session", color: "accent" as const }] : []),
			...(m.door ? [{ id: "d", label: `Door per call: ${printable(m.door)}`, color: "accent" as const }] : []),
			{ id: "n", label: "No", color: "accent" },
		];
	}
	reads(k: string): boolean {
		return this.buttons.some((b) => b.id === k) || k === "escape" || k === "enter" || FOCUS_KEYS.has(k);
	}
	handle(k: string): SocketChoice | "aborted" | undefined {
		if (FOCUS_KEYS.has(k)) {
			this.focus = moveFocus(this.focus, k, this.buttons.length);
			return undefined;
		}
		if (k === "enter") return this.handle(this.buttons[this.focus].id);
		if (k === "escape") return "aborted";
		if (!this.buttons.some((b) => b.id === k)) return undefined;
		return k === "s" ? "session" : k === "d" ? "door" : "no";
	}
	click(id: string): SocketChoice | "aborted" | undefined {
		return this.handle(id);
	}
}

export const socketCardScreen = (m: SocketCardModel, st: SocketCardState, width: number, t: ThemeLike): Screen => folderCardScreen(m, st, width, t);

export interface Counters {
	auto: number;
	asking: number;
	blocked: number;
}

export function statusText(c: Counters, tainted: boolean, t: ThemeLike, off = false, jobs?: { mine: number; leftovers?: string }): string {
	// T24 (I.job): the session's jobs and what other sessions left, after the rest; none: as at 9c73fae.
	const j = jobs && (jobs.mine || jobs.leftovers) ? `  ${t.fg("muted", [jobs.mine ? `jobs ${jobs.mine}` : "", jobs.leftovers ? printable(jobs.leftovers) : ""].filter(Boolean).join(" · "))}` : "";
	if (off) return `${t.fg("warning", `○ guard off${tainted ? " · secret read" : ""}`)}  ${t.fg("muted", `downloads checked · /guard on resumes · ${c.auto} auto`)}${j}`;
	if (tainted) return `${t.fg("warning", "▲ guard · secret read")}  ${t.fg("muted", `network asks · ${c.auto} auto`)}${j}`;
	return `${t.fg("success", "●")} ${t.fg("muted", `guard  ${c.auto} auto · ${c.asking} asking · ${c.blocked} blocked`)}${j}`;
}

/** Why a call was allowed, for the dim tag on its tool line. */
export function allowTag(d: Decision, saved: SavedRule[], asked?: { where?: Where | "once"; script?: boolean }): string | undefined {
	if (asked) {
		if (asked.script && asked.where && asked.where !== "once") return `you · script · ${asked.where}`;
		return asked.where === undefined || asked.where === "once" ? "you · once" : asked.where === "session" ? "you · session" : `you · always · ${asked.where}`;
	}
	if (d.stage === "script-allow") {
		const sc = d.matchedScripts?.[0];
		return `script · ${sc ? (sc.source ?? sc.scope) : "session"}`;
	}
	if (d.stage === "builtin") return d.subjects[0]?.tool === "bash" ? "read-only" : d.reason;
	if (d.stage === "folder-trust") return "trusted folder";
	if (d.stage === "off") return "guard off";
	if (d.stage === "host-trust") return `read-only · ${d.matched?.find((r) => r.readonly)?.host ?? "host"}`;
	if (d.stage === "jev") return `Jev ${(1 - (d.jev?.probabilities?.allow ?? 0)).toFixed(2)}`;
	if (d.stage === "rule") {
		const sr = saved.find((s) => d.matched?.includes(s.rule));
		if (!sr) return "rule";
		return sr.scope === "session" ? "this session" : `always · ${sr.source ?? sr.scope}`;
	}
	return undefined;
}

/** Append a dim tag at the right of the first line when it fits. */
export function withTag(lines: string[], tag: string | undefined, width: number, t: ThemeLike): string[] {
	if (!tag || lines.length === 0) return lines;
	const first = lines[0].replace(/\s+$/, "");
	const label = t.fg("dim", tag);
	const gap = width - visibleWidth(first) - visibleWidth(label);
	if (gap < 2) return lines;
	return [first + " ".repeat(gap) + label, ...lines.slice(1)];
}

/** The Blocked mockup: a hard-deny result line, allowed tool lines with tags, the footer. */
export function renderTranscript(blockedReason: string, rows: [string, string | undefined][], counters: Counters, width: number, t: ThemeLike): string[] {
	const out = wrap(`${t.fg("error", "■ blocked")} ${t.fg("text", `by pi-guard (hard rule): ${blockedReason}`)}`, width);
	out.push(...wrap(t.fg("muted", "Hard rules never prompt; the agent was told why."), width, "  "), "");
	for (const [line, tag] of rows) out.push(...withTag([truncateToWidth(t.fg("text", line), width)], tag, width, t));
	out.push("", truncateToWidth(statusText(counters, false, t), width), truncateToWidth(statusText(counters, true, t), width));
	return out;
}

// ---------------------------------------------------------------------------
// Rules manager
// ---------------------------------------------------------------------------

export type Tab = "all" | "project" | "global" | "session";
export const TABS: Tab[] = ["all", "project", "global", "session"];

export interface RulesRow {
	saved: SavedRule;
	effect: Effect;
	label: string;
	where: string;
	scope: string;
	hits: number;
	last: string;
}

export function relTime(iso: string | undefined, now: Date): string {
	if (!iso) return "—";
	const s = (now.getTime() - new Date(iso).getTime()) / 1000;
	if (!Number.isFinite(s)) return "—";
	if (s < 60) return "now";
	if (s < 3600) return `${Math.floor(s / 60)}m`;
	if (s < 86400) return `${Math.floor(s / 3600)}h`;
	return `${Math.floor(s / 86400)}d`;
}

export function rulesRows(saved: SavedRule[], env: Env, now: Date): RulesRow[] {
	return saved.map((s) => ({
		saved: s,
		effect: s.rule.effect,
		label: ruleLabel({ ...s.rule, effect: "allow" }, env),
		where: whereLabel(s.rule, env),
		scope: s.source ?? s.scope,
		hits: s.hits ?? 0,
		last: relTime(s.lastUsed, now),
	}));
}

export interface ScriptPickerRow {
	entry: ScriptEntry;
	disk: ScriptDiskStatus;
	label: string;
	confirmText: string;
}

/** Format saved script entries with live disk status for the Scripts manager picker. */
export function scriptPickerRows(entries: readonly ScriptEntry[], env: Env): ScriptPickerRow[] {
	const displayEnv = canonicalDisplayEnv(env);
	return entries.map((entry) => {
		const disk = inspectScriptEntry(entry, env);
		const scope = entry.source ?? entry.scope;
		const runner = entry.runner ?? "direct";
		const p = tildePath(entry.invocationPath ?? entry.path, displayEnv);
		const statusLabel = disk.status === "changed" ? "CHANGED" : disk.status;
		const label = printable(`[${scope}] ${runner} ${p} [${shortHash(entry.sha256)}] (${statusLabel})`);
		const confirmText = printable(`${describeScript(entry, displayEnv)} [${shortHash(entry.sha256)}] (${scope})`);
		return { entry, disk, label, confirmText };
	});
}

export type RulesAction =
	| { kind: "folders" }
	| { kind: "scripts" }
	| { kind: "edit" | "move" | "delete"; row: RulesRow }
	| { kind: "test" | "filter" | "open" | "close" };

export class RulesState {
	folderCount = 0;
	scriptCount = 0;
	tab: Tab = "all";
	sel = 0;
	filter = "";
	/** Region key under the mouse pointer (fullscreen mode only). */
	hover?: string;
	constructor(
		public rows: RulesRow[],
		public notes: string[] = [],
		public notesFile = "",
	) {}

	visible(): RulesRow[] {
		const f = this.filter.toLowerCase();
		return this.rows.filter((r) => (this.tab === "all" || r.scope === this.tab || (this.tab === "global" && r.scope === "config")) && (!f || `${r.effect} ${r.label} ${r.where}`.toLowerCase().includes(f)));
	}
	count(tab: Tab): number {
		return this.rows.filter((r) => tab === "all" || r.scope === tab || (tab === "global" && r.scope === "config")).length;
	}

	handle(k: string): RulesAction | undefined {
		const vis = this.visible();
		const row = vis[this.sel];
		if (k === "escape") {
			if (this.filter) {
				this.filter = "";
				this.sel = 0;
				return undefined;
			}
			return { kind: "close" };
		}
		if (k === "f" && this.folderCount) return { kind: "folders" };
		if (k === "x" && this.scriptCount) return { kind: "scripts" };
		if (k === "q") return { kind: "close" };
		if (k === "up") this.sel = Math.max(0, this.sel - 1);
		else if (k === "down") this.sel = Math.min(Math.max(0, vis.length - 1), this.sel + 1);
		else if (k === "left" || k === "right" || k === "tab") {
			const i = TABS.indexOf(this.tab);
			this.tab = TABS[(i + (k === "left" ? TABS.length - 1 : 1)) % TABS.length];
			this.sel = 0;
		} else if ((k === "e" || k === "m" || k === "d") && row) return { kind: k === "e" ? "edit" : k === "m" ? "move" : "delete", row };
		else if (k === "t") return { kind: "test" };
		else if (k === "/") return { kind: "filter" };
		else if (k === "o") return { kind: "open" };
		return undefined;
	}

	/** A click on a region: "row:i" selects (a double click edits), "tab:<tab>" switches tab, anything else is a key. */
	click(id: string, clickCount = 1): RulesAction | undefined {
		const row = id.match(/^row:(\d+)$/);
		if (row) {
			const i = Number(row[1]);
			if (clickCount >= 2 && i === this.sel) return this.handle("e");
			this.sel = i;
			return undefined;
		}
		const tab = TABS.find((x) => id === `tab:${x}`);
		if (tab) {
			this.tab = tab;
			this.sel = 0;
			return undefined;
		}
		return this.handle(id);
	}
}

/** The rules manager with its click regions. */
export function rulesScreen(st: RulesState, width: number, t: ThemeLike, message?: string): Screen {
	const regions: Region[] = [];
	const lines = renderRules(st, width, t, message, regions);
	return { lines, regions: regions.filter((r) => r.row < lines.length) };
}

export function renderRules(st: RulesState, width: number, t: ThemeLike, message?: string, regions: Region[] = []): string[] {
	const out = [rule(width, t, "accent")];
	const tabs = TABS.map((tab) => {
		const text = `${tab} ${st.count(tab)}`;
		if (st.hover === `tab:${tab}`) return t.bg("selectedBg", t.bold(t.fg("accent", text)));
		return tab === st.tab ? t.bold(t.fg("accent", text)) : t.fg("muted", text);
	});
	const tabLine = pack(tabs, width, "  ")[0];
	const head = spread(`${t.bold(t.fg("accent", "◆ pi-guard"))}  ${t.fg("text", "rules")}`, tabLine, width);
	let tx = head.length === 1 ? width - visibleWidth(tabLine) : 0;
	const end = Math.min(width, tx + visibleWidth(tabLine));
	for (const [i, tab] of TABS.entries()) {
		const w = visibleWidth(tabs[i]);
		if (tx + w > end) break;
		regions.push({ row: out.length + head.length - 1, x0: tx, x1: tx + w, key: `tab:${tab}` });
		tx += w + 2;
	}
	out.push(...head);
	if (st.filter) out.push(t.fg("dim", `filter: ${st.filter}  (esc clears)`));
	out.push("");
	const ew = 6;
	const sw = 9;
	const uw = 6;
	const lw = 5;
	const labelW = Math.max(12, width - 2 - ew - sw - uw - lw - 4);
	out.push(truncateToWidth(t.fg("dim", `  ${cell("", ew)}${cell("rule", labelW)} ${cell("where", sw)} ${cell("used", uw)} ${cell("last", lw)}`), width));
	const vis = st.visible();
	if (vis.length === 0) out.push(t.fg("muted", st.rows.length ? "  no rules match" : "  no saved rules yet — choose “Always…” on a prompt to add one"));
	const effColor: Record<Effect, Color> = { allow: "success", deny: "error", ask: "warning" };
	const maxRows = 12;
	const start = Math.max(0, Math.min(st.sel - maxRows + 1, vis.length - maxRows));
	vis.slice(start, start + maxRows).forEach((r, j) => {
		const on = start + j === st.sel;
		const label = r.where && r.where !== "./**" && r.where !== "anywhere" ? `${r.label} in ${r.where}` : r.label;
		const line = `${on ? t.fg("accent", "▸ ") : "  "}${cell(t.fg(effColor[r.effect], r.effect), ew)}${cell(on ? t.fg("text", label) : t.fg("muted", label), labelW)} ${cell(t.fg("dim", r.scope), sw)} ${cell(t.fg("dim", `${r.hits}×`), uw)} ${cell(t.fg("dim", r.last), lw)}`;
		const id = `row:${start + j}`;
		regions.push({ row: out.length, x0: 0, x1: width, key: id });
		out.push(truncateToWidth(st.hover === id ? t.bg("selectedBg", line) : line, width));
	});
	if (st.notes.length) {
		out.push("");
		out.push(...wrap(`${t.fg("warning", "▲")} ${t.fg("warning", `${st.notes.length} note${st.notes.length === 1 ? "" : "s"}`)}  ${t.fg("muted", st.notes[0])}`, width));
		for (const n of st.notes.slice(1, 3)) out.push(...wrap(t.fg("muted", n), width, "    "));
		if (st.notes.length > 3) out.push(t.fg("dim", `    +${st.notes.length - 3} more`));
	}
	if (message) out.push("", ...wrap(t.fg("text", message), width));
	out.push("");
	const h = (id: string | undefined, k: string, label: string) => hint(t, st.hover, id, k, label);
	packHints(
		out,
		regions,
		[
			...(st.folderCount ? [h("f", "f", `Trusted folders (${st.folderCount})`)] : []),
			...(st.scriptCount ? [h("x", "x", `Scripts (${st.scriptCount})`)] : []),
			h("e", "e", "Edit"),
			h("m", "m", "Move scope"),
			h("d", "d", "Delete"),
			h("t", "t", "Test a command"),
			h("/", "/", "Filter"),
			h("o", "o", "Open file"),
			h(undefined, "←→", "scope"),
			h("escape", "esc", "close"),
		],
		width,
	);
	out.push(rule(width, t, "accent"));
	return out.map((l) => truncateToWidth(l, width));
}

/** Text form of a rule for the edit box; parseRule reads it back. */
export function ruleText(r: Rule, env: Env): string {
	const head = r.effect === "allow" ? "" : `${r.effect} `;
	if (r.tool === "edit" || r.tool === "write") return `${head}${r.tool} ${r.pathGlob ? r.pathGlob.replace(`${env.root}/`, "") : "**"}`;
	if (r.readonly) return `trust ${r.host}`;
	const flags = !r.extraArgs && r.flags?.allow?.length ? ` ${r.flags.allow.join(" ")}` : "";
	return `${head}${[r.program, ...(r.argv ?? [])].join(" ")}${flags}${r.extraArgs ? " *" : ""}`;
}
