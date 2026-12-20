/**
 * SPEC-boundary I.door (T23 P2.3, Open question 13, review F9): the plain door's herdr rule. A plain door runs any host
 * program the lists do not refuse, after a card that shows its exact argv (once; no session answer, I.keep). herdr is one
 * of them, with one rule more: a call that types into or closes pi's own pane is refused with no card. herdr takes a
 * missing target from $HERDR_PANE_ID, which is pi's own pane (herdr/src/cli/target.rs:207-214), so these are refused:
 * pane send-text, send-keys, run and close that name pi's pane in any word, use --current, or name no target or an empty
 * one; and every herdr agent subcommand that changes something (an agent name may be pi's own pane, which argv cannot
 * tell). Reads (pane layout --pane <pi's pane>) keep their card. What this does not close: the typed-input route through
 * another program (tmux, kitty, osascript) or another spelling of the pane (SPEC-boundary §C Known limit).
 */
import { argValues } from "./verdict.ts";

/** pane verbs that type into a pane or close it (positional PANE_ID first, herdr/src/api/schema/panes.rs). */
export const HERDR_PANE_TYPING: ReadonlySet<string> = new Set(["send-text", "send-keys", "run", "close"]);
/** herdr agent subcommands that change something (herdr/src/cli/agent/bindings.rs). */
export const HERDR_AGENT_MUTATING: ReadonlySet<string> = new Set(["focus", "send-keys", "rename", "prompt", "start", "attach"]);
/**
 * Review P2.3 #3: the options herdr reads before its group, each with a value (herdr/src/cli/target.rs
 * parse_machine_prefix): --machine v, --machine=v, --session v, --remote v, --remote-keybindings v, and the =v forms.
 * Any other option, or "--", before the group is refused: the door could not tell which word herdr takes as the group.
 */
const PREFIX_VALUE = /^--(machine|remote|session|remote-keybindings)$/;
const PREFIX_INLINE = /^--(machine|remote|session|remote-keybindings)=/;
/** Between group and verb herdr takes the first word as the verb (pane.rs, agent.rs: args.first()); only help may stand there. */
const BETWEEN_OK = new Set(["-h", "--help"]);

/** The herdr group and verb, after its prefix options; bad: an option the door does not know, where it stands. */
export function herdrVerb(args: readonly string[]): { group?: string; verb?: string; rest: string[]; bad?: string } {
	let i = 0;
	while (i < args.length && args[i].startsWith("-")) {
		if (PREFIX_VALUE.test(args[i])) i += 2;
		else if (PREFIX_INLINE.test(args[i])) i += 1;
		else return { rest: [], bad: args[i] };
	}
	const group = args[i];
	const next = args[i + 1];
	if (next !== undefined && next.startsWith("-")) return BETWEEN_OK.has(next) ? { group, rest: [] } : { group, rest: [], bad: next };
	return { group, verb: next, rest: args.slice(i + 2) };
}

/** The V38 line when a herdr call would type into or close pi's own pane (or may), else undefined. args: argv after herdr. */
export function herdrOwnPane(args: readonly string[], ownPane: string | undefined): string | undefined {
	const { group, verb, rest, bad } = herdrVerb(args);
	if (bad !== undefined) return `pi-guard: herdr: ${bad} before the subcommand is not an option the door knows, so it cannot tell which pane the call acts on; it is refused`;
	if (group === "agent" && verb !== undefined && HERDR_AGENT_MUTATING.has(verb))
		return `pi-guard: herdr agent ${verb} is refused at the door: an agent may be pi's own pane, which the door cannot tell from its name`;
	if (group !== "pane" || verb === undefined || !HERDR_PANE_TYPING.has(verb)) return undefined;
	const own = ownPane?.trim();
	if (own && args.some((a) => argValues(a).some((v) => v.trim() === own))) return `pi-guard: herdr pane ${verb} aimed at pi's own pane (${own}) is refused`;
	if (args.some((a) => a === "--current" || a.startsWith("--current="))) return `pi-guard: herdr pane ${verb} --current would act on pi's own pane, so it is refused`;
	const target = rest[0];
	if (target === undefined || target.trim() === "" || target.startsWith("-"))
		return `pi-guard: herdr pane ${verb} names no pane as its first word, so herdr would pick pi's own pane; it is refused`;
	return undefined;
}
