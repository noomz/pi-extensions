/**
 * SPEC-decidable I.admit, V23: every tool call is admitted by the reviewed identity of the tool that runs it, or refused.
 * A tool call carries only a name and arguments, and an extension can register a tool under a built-in's name, so the
 * identity is the name and where pi says the tool comes from (`ToolInfo.sourceInfo.path`, `builtin:<name>` for pi's own
 * tools). Unknown implementation, refuse; no card, no human exception.
 *
 * A job the guard cannot supervise is refused too (owner decisions 2026-12-15): pi waits only for the shell to exit, so a
 * background job, a detached session or a scheduled command runs on unchecked. A trailing `wait` is no proof of a join
 * (`sleep 60 & exit 0; wait` never reaches it). Interim: a foreground program's own children are not tracked yet.
 */
import path from "node:path";
import { gitGlobals, positional } from "./effects.ts";
import type { ParseResult, SimpleCommand } from "./parse.ts";

/** pi's built-in readers and their bounded helpers: admitted without a gate. */
export const BUILTIN_READERS: ReadonlySet<string> = new Set(["read", "grep", "find", "ls"]);
/** pi's built-in tools the guard decides (decide.ts GATED_TOOLS). */
const BUILTIN_GATED: ReadonlySet<string> = new Set(["bash", "edit", "write"]);
const BUILTIN_PREFIX = "builtin:";

/** What pi's tool registry says about a tool (`pi.getAllTools()`), or undefined when it lists none by that name. */
export interface ToolIdentity {
	name: string;
	sourceInfo?: { path?: string; source?: string; scope?: string; origin?: string };
}

/**
 * SPEC-decidable I.admit, V31 (owner decision 2026-12-16; list in settings from T23 P2.5): one reviewed tool of a package.
 * pi itself records where a tool was loaded from (sourceInfo); neither the agent nor an extension sets it. A tool matches an
 * entry only when every recorded fact matches: its name, source (the whole string), scope, origin, and the entry file.
 * Scope "project" is never admitted: a project's package lives where the agent can write. Role "plain": admitted with no gate, for any name but bash, edit and write. Role "gated": only for bash,
 * edit and write, through the same gate as pi's own. A package already runs in pi's process, so this grants nothing beyond
 * loading it.
 */
export interface AdmitEntry {
	tool: string;
	/** The package's name, for the refusal text. */
	pkg?: string;
	source: RegExp;
	/** "user": installed with pi install; "temporary": loaded for one run with pi -e. A project's package is never admitted. */
	scope: "user" | "temporary";
	/** "package": an installed package; "top-level": a file or folder given to pi -e. */
	origin: "package" | "top-level";
	/** The entry file: absolute, or relative to pi's agent dir until admitList resolves it. */
	path: string;
	role: "plain" | "gated";
	/** Its other tools are refused; the hint names the built-in way to do the same. */
	refuse?: Readonly<Record<string, string>>;
}

const SANDBOX = { pkg: "pi-better-sandbox", source: /^npm:pi-better-sandbox(@\S+)?$/, scope: "user", origin: "package", path: "npm/node_modules/pi-better-sandbox/index.ts" } as const;
const SANDBOX_REFUSE = { run_application: "use bash", process_list: "use bash ps", apply_patch: "use edit" };

/**
 * Open question 11: the reviewed entries pi-guard ships, merged at read time ahead of the settings entries and never
 * written to the file. pi-better-sandbox, reviewed 0.14.0 and 0.16.2 (2026-12-16): read/write/edit/bash are pi's
 * create*ToolDefinition with only the operations swapped (shared-task-sandbox.ts); with its sandbox Off, bash is pi's
 * createLocalBashOperations.
 */
export const DEFAULT_ADMIT: readonly AdmitEntry[] = [
	{ ...SANDBOX, tool: "read", role: "plain", refuse: SANDBOX_REFUSE },
	{ ...SANDBOX, tool: "bash", role: "gated", refuse: SANDBOX_REFUSE },
	{ ...SANDBOX, tool: "edit", role: "gated", refuse: SANDBOX_REFUSE },
	{ ...SANDBOX, tool: "write", role: "gated", refuse: SANDBOX_REFUSE },
];

/**
 * Open question 10: false follows V31 (entries change only by /guard admit, never by a file write), so the admit key is
 * parsed and shown but not used; true reads hand-edited entries (owner overrule). /guard admit itself writes nothing until a
 * confirm step typed input cannot pass exists (P1.4).
 */
export const ADMIT_READS_SETTINGS = false;

/** Why an entry can never take its role, or undefined. Shared by the settings parser and admitTool. */
function roleRefusal(tool: string, role: AdmitEntry["role"]): string | undefined {
	if (tool === "job_run") return "job_run is refused by name (V23)";
	if (role === "gated" && !BUILTIN_GATED.has(tool)) return `no gated role for ${tool}: only bash, edit and write go through the gate`;
	if (role === "plain" && BUILTIN_GATED.has(tool)) return `${tool} only takes the gated role`;
	return undefined;
}

/**
 * The admit key of ~/.pi/agent/pi-guard.json: a list of { tool, pkg?, source, scope, origin, path, role }. source is a
 * pattern matched against the whole recorded source. A malformed entry is skipped with a warning; the others load.
 */
export function parseAdmitEntries(raw: unknown): { entries: AdmitEntry[]; warnings: string[] } {
	const entries: AdmitEntry[] = [];
	const warnings: string[] = [];
	if (!Array.isArray(raw)) return { entries, warnings: ["admit should be a list of entries; ignored"] };
	raw.forEach((x, i) => {
		const skip = (why: string) => void warnings.push(`admit entry ${i + 1}: ${why}; skipped`);
		if (!x || typeof x !== "object" || Array.isArray(x)) return skip("expected an object");
		const o = x as Record<string, unknown>;
		const str = (k: string) => (typeof o[k] === "string" && o[k] !== "" ? (o[k] as string) : undefined);
		const tool = str("tool");
		const src = str("source");
		const file = str("path");
		if (!tool || !src || !file) return skip(`needs tool, source and path`);
		if (o.scope !== "user" && o.scope !== "temporary") return skip(`scope should be "user" or "temporary" (a project's package lives where the agent can write)`);
		if (o.origin !== "package" && o.origin !== "top-level") return skip(`origin should be "package" or "top-level"`);
		if (o.role !== "plain" && o.role !== "gated") return skip(`role should be "plain" or "gated"`);
		if (o.pkg !== undefined && typeof o.pkg !== "string") return skip("pkg should be a string");
		const why = roleRefusal(tool, o.role);
		if (why) return skip(why);
		let source: RegExp;
		try {
			source = new RegExp(`^(?:${src})$`);
		} catch {
			return skip(`source is not a valid pattern`);
		}
		entries.push({ tool, ...(o.pkg ? { pkg: o.pkg as string } : {}), source, scope: o.scope, origin: o.origin, path: file, role: o.role });
	});
	return { entries, warnings };
}

/**
 * The list admitTool reads: the built-in default, then the settings entries when readSettings is on. Each path resolved
 * against pi's agent dir (~/.pi/agent).
 */
export function admitList(settings: readonly AdmitEntry[] | undefined, agentDir: string, readSettings = ADMIT_READS_SETTINGS): readonly AdmitEntry[] {
	return [...DEFAULT_ADMIT, ...(readSettings ? (settings ?? []) : [])].map((e) => ({ ...e, path: path.resolve(agentDir, e.path) }));
}

/** Every fact pi recorded matches the entry's, the tool's name aside. */
function factsMatch(e: AdmitEntry, info: ToolIdentity | undefined): boolean {
	const s = info?.sourceInfo;
	if (!s || typeof s.source !== "string" || typeof s.path !== "string" || !path.isAbsolute(s.path)) return false;
	return s.scope === e.scope && s.origin === e.origin && e.source.test(s.source) && path.resolve(s.path) === e.path;
}

/** The entry that admits this tool in its role, or undefined (V31). */
export function admittedBy(name: string, info: ToolIdentity | undefined, list: readonly AdmitEntry[]): AdmitEntry | undefined {
	if (info?.name !== name) return undefined;
	return list.find((e) => e.tool === name && !roleRefusal(name, e.role) && factsMatch(e, info));
}

export type Admission = { kind: "admit" } | { kind: "gate" } | { kind: "refuse"; reason: string };

/** Where the tool comes from, for the record and the refusal: its source path, or "unknown". */
export function toolSource(info: ToolIdentity | undefined): string {
	return info?.sourceInfo?.path || "unknown";
}

/**
 * /guard admit <tool>: the settings entry that would admit this tool as pi recorded it, every fact exact (source escaped,
 * path relative to the agent dir when under it), role from its name; or why no entry can.
 */
export function admitEntryFor(name: string, info: ToolIdentity | undefined, agentDir: string): { entry: { tool: string; pkg?: string; source: string; scope: string; origin: string; path: string; role: AdmitEntry["role"] } } | { why: string } {
	const s = info?.sourceInfo;
	if (s?.source === "builtin" && s.path === `${BUILTIN_PREFIX}${name}`) return { why: `${name} is pi's built-in ${name}; nothing to admit` };
	if (name === "job_run") return { why: "job_run is refused by name (V23): it starts a job pi-guard cannot supervise, and no entry admits it" };
	if (!s || typeof s.source !== "string" || !s.source || typeof s.path !== "string" || !path.isAbsolute(s.path)) return { why: `pi records no source and path for ${name}, so it cannot be admitted` };
	if ((s.scope !== "user" && s.scope !== "temporary") || (s.origin !== "package" && s.origin !== "top-level"))
		return { why: `${name} cannot be admitted: pi records scope ${s.scope ?? "none"}, origin ${s.origin ?? "none"} (only scope user or temporary, origin package or top-level; a project's package lives where the agent can write)` };
	const role = BUILTIN_GATED.has(name) ? "gated" : "plain";
	const pkg = /^npm:((?:@[^/@]+\/)?[^@]+)(?:@.*)?$/.exec(s.source)?.[1];
	const rel = path.relative(agentDir, s.path);
	const file = rel && !rel.startsWith("..") && !path.isAbsolute(rel) ? rel : s.path;
	return { entry: { tool: name, ...(pkg ? { pkg } : {}), source: s.source.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), scope: s.scope, origin: s.origin, path: file, role } };
}

/** V38: what a refused tool's reason ends with. */
export const admitHint = (name: string) => `; to admit it after you look at it: /guard admit ${name}`;

/**
 * I.admit: built-in readers are admitted, the built-in bash, edit and write are gated, job_run is refused whatever the list
 * says (V23), a tool an entry of the list matches takes that entry's role (V31), everything else is refused.
 */
export function admitTool(name: string, info: ToolIdentity | undefined, list: readonly AdmitEntry[] = []): Admission {
	const builtin = info?.name === name && info.sourceInfo?.source === "builtin" && info.sourceInfo.path === `${BUILTIN_PREFIX}${name}`;
	if (builtin && BUILTIN_READERS.has(name)) return { kind: "admit" };
	if (builtin && BUILTIN_GATED.has(name)) return { kind: "gate" };
	if (name === "job_run")
		return {
			kind: "refuse",
			reason:
				"job_run starts a job that outlives the call, and pi-guard cannot supervise one yet. Run builds and tests in the foreground with bash; a long-lived job such as a dev server is started by the person",
		};
	const entry = admittedBy(name, info, list);
	if (entry) return entry.role === "gated" ? { kind: "gate" } : { kind: "admit" };
	// No hint for a tool pi does not list: /guard admit only knows loaded tools.
	const hint = info ? admitHint(name) : "";
	const pkg = info?.name === name ? list.find((e) => factsMatch(e, info)) : undefined;
	if (pkg) {
		const instead = pkg.refuse?.[name];
		return { kind: "refuse", reason: `${name} (from ${pkg.pkg ?? toolSource(info)}) is not one of its tools pi-guard reviewed${instead ? `; ${instead}` : ""}${hint}` };
	}
	const from = info ? ` (from ${toolSource(info)})` : " (not in pi's tool registry)";
	if (BUILTIN_GATED.has(name) || BUILTIN_READERS.has(name))
		return { kind: "refuse", reason: `${name}${from} is not pi's built-in ${name}, so pi-guard cannot check what it does${hint}` };
	return { kind: "refuse", reason: `${name}${from} is a tool pi-guard has not reviewed, so it cannot check what it does. Use read, grep, find, ls, bash, edit or write${hint}` };
}

/** The first word that is not an option. A value option before it (`-t service`) makes it the value, which reads as no listed verb. */
const verb = (args: string[]) => args.find((a) => !a.startsWith("-")) ?? "";

/**
 * What a call to a service, session or scheduler program does to the lifetime of what it controls (owner decision
 * 2026-12-15: refuse only what starts or schedules). "none": reads, or not this table's concern. "start": starts or
 * schedules a job that outlives the call, refused (V23). "stop": stops, reloads or removes one; the normal pipeline
 * decides. "card": anything else, unclassified, so a person decides on a card (never a rule, Jev or the box): a verb
 * missing from "start" fails to a card, never to an automatic allow.
 */
export type ServiceKind = "none" | "start" | "stop" | "card";

const by = (read: RegExp, start: RegExp, stop: RegExp) => (a: string[]): ServiceKind => {
	const v = verb(a);
	return read.test(v) ? "none" : start.test(v) ? "start" : stop.test(v) ? "stop" : "card";
};
const NEVER = /$^/;

const SERVICES: Record<string, (args: string[]) => ServiceKind> = {
	crontab: (a) => {
		const rest = a[0] === "-u" ? a.slice(2) : a;
		return rest.length === 1 && rest[0] === "-l" ? (a === rest ? "none" : "card") : rest.length === 1 && rest[0] === "-r" ? "stop" : "start";
	},
	at: (a) => (a.length === 1 && a[0] === "-l" ? "none" : a[0] === "-r" || a[0] === "-d" ? "stop" : "start"),
	batch: () => "start",
	"systemd-run": () => "start",
	systemctl: by(
		/^(status|show|cat|help|list-[\w-]+|is-[\w-]+)?$/,
		/^(start|restart|try-restart|reload-or-restart|try-reload-or-restart|condrestart|force-reload|enable|reenable|link|preset|preset-all|add-wants|add-requires|isolate|set-default|default|rescue|emergency|edit|revert|unmask)$/,
		/^(stop|kill|reload|daemon-reload|reset-failed|disable|mask|freeze|thaw|clean)$/,
	),
	launchctl: by(/^(list|print[\w-]*|blame|version|help)$/, /^(load|bootstrap|kickstart|submit|start|enable)$/, /^(unload|bootout|stop|remove|disable|kill)$/),
	busctl: () => "card",
	gdbus: () => "card",
	"dbus-send": () => "card",
	loginctl: by(
		/^(list-[\w-]+|session-status|show-session|user-status|show-user|seat-status|show-seat|help)?$/,
		/^enable-linger$/,
		/^(terminate-(user|session|seat)|kill-(user|session)|disable-linger|(un)?lock-sessions?)$/,
	),
	setsid: () => "start",
	disown: () => "start",
	// tmux takes any unique prefix of a command name and many spawn a shell: a word ending in ; chains another command,
	// and a #() format runs one. A verb in no list gets a card.
	tmux: (a) => {
		if (a.some((x) => x.endsWith(";") || x.includes("#("))) return "start";
		const v = verb(a);
		if (/^(ls|list-[\w-]+|has|has-session|capture-pane|capturep|display|display-message|show|show-options|info)$/.test(v)) return "none";
		if (v === "" || /^(new|send|split|respawn|run|pipe|source|if|attach|start)/.test(v)) return "start";
		return /^(kill-(session|server|window|pane)|killw|killp|detach(-client)?)$/.test(v) ? "stop" : "card";
	},
	screen: (a) => (a.length === 1 && /^-(ls|list)$/.test(a[0]) ? "none" : "start"),
	"start-stop-daemon": (a) => (a.some((x) => x === "-S" || x === "--start") ? "start" : a.some((x) => x === "-K" || x === "--stop") ? "stop" : "card"),
	daemonize: () => "start",
	brew: (a) => (a[0] !== "services" ? "none" : by(/^(list|info)?$/, /^(start|run|restart)$/, /^(stop|kill)$/)(a.slice(1))),
};

/** The ServiceKind of one parsed command (`git maintenance` included). */
export function serviceKind(c: SimpleCommand): ServiceKind {
	if (c.program === "git") {
		if (positional(c)[0] !== "maintenance") return "none";
		const sub = c.args[gitGlobals(c).length + 1] ?? "";
		return sub === "run" ? "none" : /^(start|register)$/.test(sub) ? "start" : /^(stop|unregister)$/.test(sub) ? "stop" : "card";
	}
	return SERVICES[c.program]?.(c.args) ?? "none";
}

/** Why a job this parsed call starts may outlive it, or undefined. Each form is one pi-guard can name from the parse. */
export function outlivesWhy(parsed: ParseResult): string | undefined {
	if (parsed.detached || parsed.hasBackground) return "starts a background job (`&`, `sudo -b` or a process substitution), which a trailing `wait` does not prove joined";
	if (parsed.unknown.some((u) => u.includes("Coproc"))) return "starts a coprocess";
	for (const c of parsed.commands) {
		if (c.via.includes("nohup")) return "runs a command under nohup";
		if (serviceKind(c) === "start") return `${[c.program, ...positional(c).slice(0, 2)].join(" ")} starts or schedules a job that outlives the call`;
	}
	return undefined;
}

type Prep = { parsed?: ParseResult; remotes?: readonly { host: string; parsed: ParseResult }[] };

/**
 * SPEC-boundary I.job (T24, D4): the service starts whose process stays in the sandbox. Review G1 F1: setsid and daemonize
 * are not parsed wrappers (src/parse.ts PLAIN_WRAPPERS), so their inner command would go unchecked; they stay refused.
 */
export const IN_BOX_STARTS: ReadonlySet<string> = new Set(["disown"]);

/** Programs refused as jobs because the parse cannot see the command they run (review G1 F1): the refusal names the way that works. */
const HIDDEN_STARTS: ReadonlySet<string> = new Set(["setsid", "daemonize"]);

/**
 * SPEC-boundary I.job (T24, D4): the outlivesWhy text when every lifetime reason in this parse is a form whose processes
 * stay in the box: a background job (`&`, `sudo -b`, a process substitution), a coprocess, nohup (a parsed wrapper), or
 * disown. Undefined when the parse has none, or has any other start (a service, scheduler or terminal server).
 */
export function jobFormWhy(parsed: ParseResult): string | undefined {
	const why = outlivesWhy(parsed);
	if (!why) return undefined;
	for (const c of parsed.commands) if (serviceKind(c) === "start" && !IN_BOX_STARTS.has(c.program)) return undefined;
	return why;
}

/** outlivesWhy over the remote scripts of a call (a plain ssh call): such a job never runs in the box (V23). */
export function remoteLifetimeWhy(prep: Prep): string | undefined {
	for (const r of prep.remotes ?? []) {
		const why = outlivesWhy(r.parsed);
		if (why) return `on ${r.host}: ${why}`;
	}
	return undefined;
}

/** V38: with jobs on, the way to run what setsid or daemonize would have run as a job. */
export function hiddenStartHint(parsed: ParseResult | undefined): string | undefined {
	const c = parsed?.commands.find((x) => HIDDEN_STARTS.has(x.program));
	return c ? `${c.program} hides the command it runs from pi-guard; run it as \`X &\` or \`nohup X &\` instead, and it runs in the sandbox as a job` : undefined;
}

/** Why a person must decide this call on a card: a service, session or scheduler verb pi-guard does not classify. */
export function serviceCardWhy(prep: Prep): string | undefined {
	for (const [where, p] of [["", prep.parsed], ...(prep.remotes ?? []).map((r) => [`on ${r.host}: `, r.parsed] as const)] as const) {
		const c = p?.commands.find((x) => serviceKind(x) === "card");
		if (c) return `${where}${[c.program, ...positional(c).slice(0, 2)].join(" ")} controls services or sessions in a way pi-guard does not classify, so a person decides`;
	}
	return undefined;
}

/** outlivesWhy over the call and every remote script it runs (a plain ssh call). */
export function lifetimeWhy(prep: Prep): string | undefined {
	if (!prep.parsed) return undefined;
	return outlivesWhy(prep.parsed) ?? remoteLifetimeWhy(prep);
}
