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
import { gitGlobals, positional } from "./effects.ts";
import type { ParseResult } from "./parse.ts";

/** pi's built-in readers and their bounded helpers: admitted without a gate. */
export const BUILTIN_READERS: ReadonlySet<string> = new Set(["read", "grep", "find", "ls"]);
/** pi's built-in tools the guard decides (decide.ts GATED_TOOLS). */
const BUILTIN_GATED: ReadonlySet<string> = new Set(["bash", "edit", "write"]);
const BUILTIN_PREFIX = "builtin:";

/** What pi's tool registry says about a tool (`pi.getAllTools()`), or undefined when it lists none by that name. */
export interface ToolIdentity {
	name: string;
	sourceInfo?: { path?: string; source?: string };
}

export type Admission = { kind: "admit" } | { kind: "gate" } | { kind: "refuse"; reason: string };

/** Where the tool comes from, for the record and the refusal: its source path, or "unknown". */
export function toolSource(info: ToolIdentity | undefined): string {
	return info?.sourceInfo?.path || "unknown";
}

/** I.admit: built-in readers are admitted, the built-in bash, edit and write are gated, everything else is refused. */
export function admitTool(name: string, info: ToolIdentity | undefined): Admission {
	const builtin = info?.name === name && info.sourceInfo?.source === "builtin" && info.sourceInfo.path === `${BUILTIN_PREFIX}${name}`;
	if (builtin && BUILTIN_READERS.has(name)) return { kind: "admit" };
	if (builtin && BUILTIN_GATED.has(name)) return { kind: "gate" };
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
const verb = (args: string[]) => args.find((a) => !a.startsWith("-"));

/** Programs that can schedule code or start a process that runs after the call, and the calls of each that only read. */
const SCHEDULERS: Record<string, (args: string[]) => boolean> = {
	crontab: (a) => a.length === 1 && a[0] === "-l",
	at: (a) => a.length === 1 && a[0] === "-l",
	batch: () => false,
	"systemd-run": () => false,
	systemctl: (a) => /^(status|show|cat|help|list-[\w-]+|is-[\w-]+)?$/.test(verb(a) ?? ""),
	launchctl: (a) => /^(list|print[\w-]*|blame|version|help)$/.test(verb(a) ?? ""),
	busctl: () => false,
	gdbus: () => false,
	"dbus-send": () => false,
	loginctl: (a) => /^(list-[\w-]+|session-status|show-session|user-status|show-user|seat-status|show-seat|help)?$/.test(verb(a) ?? ""),
	setsid: () => false,
	disown: () => false,
	// tmux takes any unique prefix of a command name and many spawn a shell, so only exact read verbs run. A word ending
	// in ; chains another command, and a #() format runs one.
	tmux: (a) => !a.some((x) => x.endsWith(";") || x.includes("#(")) && /^(ls|list-[\w-]+|has|has-session|capture-pane|capturep|display|display-message|show|show-options|info)$/.test(verb(a) ?? ""),
	screen: (a) => a.length === 1 && /^-(ls|list)$/.test(a[0]),
	"start-stop-daemon": () => false,
	daemonize: () => false,
	brew: (a) => !(a[0] === "services" && /^(start|run|restart)$/.test(a[1] ?? "")),
};

/** Why a job this parsed call starts may outlive it, or undefined. Each form is one pi-guard can name from the parse. */
export function outlivesWhy(parsed: ParseResult): string | undefined {
	if (parsed.detached || parsed.hasBackground) return "starts a background job (`&`, `sudo -b` or a process substitution), which a trailing `wait` does not prove joined";
	if (parsed.unknown.some((u) => u.includes("Coproc"))) return "starts a coprocess";
	for (const c of parsed.commands) {
		if (c.via.includes("nohup")) return "runs a command under nohup";
		if (SCHEDULERS[c.program] && !SCHEDULERS[c.program](c.args)) return `${c.program} schedules a command or starts one that outlives the call`;
		if (c.program === "git" && positional(c)[0] === "maintenance" && c.args[gitGlobals(c).length + 1] !== "run") return "git maintenance schedules a command for later";
	}
	return undefined;
}

/** outlivesWhy over the call and every remote script it runs (a plain ssh call). */
export function lifetimeWhy(prep: { parsed?: ParseResult; remotes?: readonly { host: string; parsed: ParseResult }[] }): string | undefined {
	if (!prep.parsed) return undefined;
	const local = outlivesWhy(prep.parsed);
	if (local) return local;
	for (const r of prep.remotes ?? []) {
		const why = outlivesWhy(r.parsed);
		if (why) return `on ${r.host}: ${why}`;
	}
	return undefined;
}
