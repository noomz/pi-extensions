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

type ReaderName = "read" | "grep" | "find" | "ls";
type GatedName = "bash" | "edit" | "write";

/**
 * SPEC-decidable I.admit, V31 (owner decision 2026-12-16): a reviewed package whose tools replace pi's built-ins. pi itself
 * records where a tool was loaded from (sourceInfo); neither the agent nor an extension sets it. A tool is attested only
 * when every recorded fact matches: source, scope "user", origin "package", and the package's entry file in the agent
 * dir. Its role is the built-in role of the same name, never a new one: a reader is admitted, a gated tool goes through
 * the same gate as pi's own. A package already runs in pi's process, so this grants nothing beyond loading it.
 */
export interface AttestedPackage {
	pkg: string;
	source: RegExp;
	admit: readonly ReaderName[];
	gate: readonly GatedName[];
	/** Its other tools are refused; the hint names the built-in way to do the same. */
	refuse: Readonly<Record<string, string>>;
}

export const ATTESTED: readonly AttestedPackage[] = [
	{
		// Reviewed 0.14.0 and 0.16.2 (2026-12-16): read/write/edit/bash are pi's create*ToolDefinition with only the operations
		// swapped (shared-task-sandbox.ts); with its sandbox Off, bash is pi's createLocalBashOperations.
		pkg: "pi-better-sandbox",
		source: /^npm:pi-better-sandbox(@\S+)?$/,
		admit: ["read"],
		gate: ["bash", "edit", "write"],
		refuse: { run_application: "use bash", process_list: "use bash ps", apply_patch: "use edit" },
	},
];

/** The attested package a tool comes from, or undefined unless every pi-recorded fact matches (V31). */
export function attestedOf(info: ToolIdentity | undefined, agentDir: string | undefined): AttestedPackage | undefined {
	const s = info?.sourceInfo;
	if (!s || !agentDir || s.scope !== "user" || s.origin !== "package" || !s.source || !s.path) return undefined;
	return ATTESTED.find((p) => p.source.test(s.source as string) && s.path === path.join(agentDir, "npm", "node_modules", p.pkg, "index.ts"));
}

export type Admission = { kind: "admit" } | { kind: "gate" } | { kind: "refuse"; reason: string };

/** Where the tool comes from, for the record and the refusal: its source path, or "unknown". */
export function toolSource(info: ToolIdentity | undefined): string {
	return info?.sourceInfo?.path || "unknown";
}

/**
 * I.admit: built-in readers are admitted, the built-in bash, edit and write are gated, an attested package's tools take the
 * built-in role of their name (V31), everything else is refused. agentDir: pi's agent dir (~/.pi/agent).
 */
export function admitTool(name: string, info: ToolIdentity | undefined, agentDir?: string): Admission {
	const builtin = info?.name === name && info.sourceInfo?.source === "builtin" && info.sourceInfo.path === `${BUILTIN_PREFIX}${name}`;
	if (builtin && BUILTIN_READERS.has(name)) return { kind: "admit" };
	if (builtin && BUILTIN_GATED.has(name)) return { kind: "gate" };
	const pkg = info?.name === name ? attestedOf(info, agentDir) : undefined;
	if (pkg) {
		if ((pkg.admit as readonly string[]).includes(name) && BUILTIN_READERS.has(name)) return { kind: "admit" };
		if ((pkg.gate as readonly string[]).includes(name) && BUILTIN_GATED.has(name)) return { kind: "gate" };
		const hint = pkg.refuse[name];
		return { kind: "refuse", reason: `${name} (from ${pkg.pkg}) is not one of its tools pi-guard reviewed${hint ? `; ${hint}` : ""}` };
	}
	if (name === "job_run")
		return {
			kind: "refuse",
			reason:
				"job_run starts a job that outlives the call, and pi-guard cannot supervise one yet. Run builds and tests in the foreground with bash; a long-lived job such as a dev server is started by the person",
		};
	const from = info ? ` (from ${toolSource(info)})` : " (not in pi's tool registry)";
	if (BUILTIN_GATED.has(name) || BUILTIN_READERS.has(name))
		return { kind: "refuse", reason: `${name}${from} is not pi's built-in ${name}, so pi-guard cannot check what it does` };
	return { kind: "refuse", reason: `${name}${from} is a tool pi-guard has not reviewed, so it cannot check what it does. Use read, grep, find, ls, bash, edit or write` };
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
	const local = outlivesWhy(prep.parsed);
	if (local) return local;
	for (const r of prep.remotes ?? []) {
		const why = outlivesWhy(r.parsed);
		if (why) return `on ${r.host}: ${why}`;
	}
	return undefined;
}
