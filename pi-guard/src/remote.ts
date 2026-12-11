/**
 * Commands run on another machine through a plain ssh call, read as if they
 * ran there. Only forms every login shell (sh, bash, zsh, fish) reads the same
 * way are expanded; anything else stays one opaque remote-exec call.
 */
import { ambiguousSubcommand, type Env, envKeepsReadonly, onlySetsDir, pathArgs, readonlyProgram, recursiveContent, sensitiveTags, sshArgs, standardProgram, tagsOf } from "./effects.ts";
import { DYN, isWriteRedirect, type ParseResult, parseCommand, type Redirect, searchesCdpath, type SimpleCommand, TART_MARK } from "./parse.ts";
import { callKeepsEnv } from "./forge.ts";
import type { Subject } from "./rules.ts";

/** Stand-in for the remote home and cwd: `~/.ssh` stays a secret path, local paths never match. The host's CDPATH is not known, so it counts as set. */
export const REMOTE_ENV: Env = { root: "/remote-home", home: "/remote-home", cdpath: true, scratch: [], credentialEnv: {} };

/** Destination as typed: `host` or `user@host`. No ports, URLs or options. */
const HOST = /^[A-Za-z0-9_][\w.-]*(@[A-Za-z0-9_][\w.-]*)?$/;
/**
 * A word the parser read as `user@` plus the address of a tart VM, as the destination `user@tart:NAME` that a trust rule names.
 * `rest` is the text after the address. Undefined for any other word.
 */
function tartDestination(word: string): { endpoint: string; rest: string } | undefined {
	const m = TART_MARK.exec(word);
	if (!m) return undefined;
	const user = word.slice(0, m.index);
	if (user !== "" && !/^[\w.-]+@$/.test(user)) return undefined;
	return { endpoint: `${user}tart:${m[1]}`, rest: word.slice(m.index + m[0].length) };
}

/** Some word or write redirect is unknown, apart from the words that name a tart VM. */
const unknownArgs = (c: SimpleCommand): boolean => c.args.some((a, i) => a.includes(DYN) && c.tart?.[i] === undefined) || c.redirects.some((r) => r.target === null && isWriteRedirect(r));

/** The words of a command's args, with the ones that name a tart VM spelled as the parser read them. */
const argWords = (c: SimpleCommand): string[] => c.args.map((a, i) => c.tart?.[i] ?? a);

/** ssh flags that change neither who we are, where we connect, nor what runs locally. */
const BENIGN_FLAGS = new Set("qTtn46Cvxa");
const BENIGN_OPTIONS = /^(ConnectTimeout|BatchMode|ServerAliveInterval|ServerAliveCountMax|LogLevel)=[\w.-]+$/i;
/** Unquoted characters every login shell reads the same way: words, spaces, list and pipe operators. */
const PORTABLE_CHAR = /[A-Za-z0-9_@+=:,./~* \t;&|-]/;

/**
 * sh, bash, zsh and fish read the script the same way: portable characters
 * outside quotes, single quotes without a backslash (fish treats \\ and \' in
 * them as escapes), double quotes without \ $ backtick ! (no expansion anywhere).
 */
function portable(script: string): boolean {
	for (let i = 0; i < script.length; i++) {
		const ch = script[i];
		if (ch === "'" || ch === '"') {
			const end = script.indexOf(ch, i + 1);
			if (end < 0) return false;
			const inner = script.slice(i + 1, end);
			if (ch === "'" ? inner.includes("\\") : /[\\$`!]/.test(inner)) return false;
			i = end;
		} else if (!PORTABLE_CHAR.test(ch)) return false;
	}
	return true;
}

/** sh or bash by name or at a standard path. */
const POSIX_SHELL = /^((\/usr)?\/bin\/)?(ba)?sh$/;

export interface RemoteScript {
	host: string;
	script: string;
}

/**
 * Split ssh argv the way OpenSSH does: options, destination, more options
 * (ssh parses again after the host), then the command. Undefined unless every
 * option is benign.
 */
function sshSplit(args: string[]): { host: string; command: string[]; noStdin: boolean } | undefined {
	let host: string | undefined;
	let optionsDone = false;
	let noStdin = false;
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a.includes(DYN)) return undefined;
		if (!optionsDone && a === "--") {
			optionsDone = true;
			continue;
		}
		if (!optionsDone && a.startsWith("-") && a !== "-") {
			const value = a === "-o" ? args[++i] : a.startsWith("-o") ? a.slice(2) : undefined;
			if (value !== undefined ? !BENIGN_OPTIONS.test(value) : ![...a.slice(1)].every((ch) => BENIGN_FLAGS.has(ch))) return undefined;
			if (value === undefined && a.includes("n")) noStdin = true;
			continue;
		}
		if (host !== undefined) return { host, command: args.slice(i), noStdin };
		host = a;
	}
	return host === undefined ? undefined : { host, command: [], noStdin };
}

/** Transport endpoints as typed, independent of whether the remote body can be expanded. */
export function transportEndpoints(c: SimpleCommand): string[] {
	const copy = c.program === "scp" || c.program === "rsync";
	if (!copy && c.program !== "ssh" && c.program !== "sftp") return [];
	const words = argWords(c);
	const operands = copy ? words : [sshArgs({ ...c, args: words }).host];
	const hosts = new Set<string>();
	for (const arg of operands) {
		if (!arg || arg.startsWith("-")) continue;
		const tart = tartDestination(arg);
		if (tart) {
			if (tart.rest === "" ? !copy : tart.rest.startsWith(":")) hosts.add(tart.endpoint);
			continue;
		}
		const uri = /^(?:rsync|scp|sftp|ssh):\/\/([^/:]+)(?:[:/]|$)/.exec(arg);
		const endpoint = uri?.[1] ?? (copy || c.program === "sftp" ? arg.split(":")[0] : arg);
		if (copy && !arg.includes(":")) continue;
		if (HOST.test(endpoint)) hosts.add(endpoint);
	}
	return [...hosts];
}

export function hostname(endpoint: string): string {
	return endpoint.slice(endpoint.lastIndexOf("@") + 1);
}

/**
 * The destination and the script of a plain ssh call, or undefined. A call whose HOME an earlier statement changed is
 * refused: its words were resolved with the old ~ (`export HOME=~/.kube; ssh h cat ~/config` reads ~/.kube/config).
 * o.staleHome lets hard-deny still read such a script, as a denylist that only adds denies.
 */
export function remoteScript(c: SimpleCommand, o: { staleHome?: boolean } = {}): RemoteScript | undefined {
	if (c.program !== "ssh" || (c.dynamicContext && !o.staleHome) || unknownArgs(c) || c.via.length || c.assigns.length || c.piped) return undefined;
	const s = sshSplit(argWords(c));
	const tart = s && tartDestination(s.host);
	if (!s || (tart ? tart.rest !== "" : !HOST.test(s.host))) return undefined;
	if (tart) s.host = tart.endpoint;
	const heredocs = c.redirects.filter((r) => r.op === "<<" || r.op === "<<-");
	// Local output may only be merged or discarded (2>&1, 2>/dev/null); anything else is a local effect.
	const harmless = (r: Redirect) => (r.op === ">" || r.op === ">&" || r.op === ">>") && (r.target === "/dev/null" || /^&[0-9]+$/.test(r.target ?? ""));
	if (heredocs.length > 1 || c.redirects.some((r) => !heredocs.includes(r) && !harmless(r))) return undefined;
	if (heredocs.length === 1) {
		// Only sh or bash reading the script from stdin; a bare heredoc goes to the login shell.
		const [sh, flag, ...more] = s.command;
		const doc = heredocs[0];
		const stdin = c.redirects.findLast((r) => r.fd === undefined ? r.op.startsWith("<") : /^0+$/.test(r.fd));
		if (s.noStdin || stdin !== doc) return undefined;
		const body = doc.body;
		if (!POSIX_SHELL.test(sh ?? "") || (flag !== undefined && flag !== "-s") || more.length || body === undefined) return undefined;
		return { host: s.host, script: body };
	}
	if (s.command.length === 0) return undefined;
	const script = s.command.join(" ");
	// zsh expands a word that starts with = to a program path.
	if (!portable(script) || /(^|[\s;&|])=/.test(script)) return undefined;
	return { host: s.host, script };
}

export interface Remote extends RemoteScript {
	parsed: ParseResult;
}

/** Keep complete remote scripts for policy and exhausted walks for hard-deny. */
export function expandRemote(c: SimpleCommand, o: { staleHome?: boolean } = {}): Remote | undefined {
	const r = remoteScript(c, o);
	if (!r) return undefined;
	const parsed = parseCommand(r.script, REMOTE_ENV.root, REMOTE_ENV);
	if (!parsed.budgetExhausted && (!parsed.ok || parsed.commands.length === 0)) return undefined;
	return { ...r, parsed };
}

/** A remote cd that only sets the dir and cannot follow the host's CDPATH, which may lead anywhere, private dirs included. */
export function remoteSetsDir(c: SimpleCommand): boolean {
	return onlySetsDir(c) && !followsCdpath(c);
}

function followsCdpath(c: SimpleCommand): boolean {
	const target = c.args.find((a) => !a.startsWith("-"));
	return (c.program === "cd" || c.program === "pushd") && target !== undefined && searchesCdpath(target);
}

/** A command on a trusted host that only reads: no writes, redirects, wrappers, secrets or sensitive effects. */
export function remoteReadonly(c: SimpleCommand): boolean {
	if (followsCdpath(c)) return false;
	// overlaps() relies on an ambiguous subcommand never being read-only here.
	if (c.dynamic || ambiguousSubcommand(c) || c.via.length || !envKeepsReadonly(c) || c.redirects.length) return false;
	if (!readonlyProgram(c) || recursiveContent(c)) return false;
	// Dot-files hold tokens and history (~/.config/gh, ~/.zsh_history); only the secret patterns would stop them otherwise.
	if (c.args.some((a) => a.split(/[/=]/).some((part) => part.startsWith(".") && part !== "." && part !== ".."))) return false;
	// Process environments and per-user app data (mail, browser history), wherever the remote home is.
	const privateDir = (p: string) => p === "/proc" || p.startsWith("/proc/") || /^\/(Users|home)\/[^/]+\/Library(\/|$)/.test(p) || p.startsWith(`${REMOTE_ENV.home}/Library`);
	if (pathArgs(c, REMOTE_ENV).some((p) => p !== null && privateDir(p))) return false;
	const tags = tagsOf(c, REMOTE_ENV);
	return !tags.has("destructive") && sensitiveTags(tags).length === 0;
}

/**
 * One subject per command; a plain ssh call becomes the commands it runs on its host. With the call's text,
 * local subjects are marked envFixed when no statement can change their environment (see callKeepsEnv).
 */
export function bashSubjects(parsed: ParseResult, text?: string): { subjects: Subject[]; remotes: Remote[]; transports: Subject[] } {
	const fixed = text !== undefined && callKeepsEnv(text, parsed) ? { envFixed: true as const } : {};
	const subjects: Subject[] = [];
	const remotes: Remote[] = [];
	const transports: Subject[] = [];
	for (const cmd of parsed.commands) {
		for (const endpoint of transportEndpoints(cmd)) {
			transports.push({ tool: "bash", cmd, host: endpoint });
			const host = hostname(endpoint);
			if (endpoint !== host) transports.push({ tool: "bash", cmd, host });
		}
		const r = expandRemote(cmd, { staleHome: true });
		if (r) remotes.push(r);
		// Hard-deny reads every remote script, but only a real ssh with a clean environment and a known HOME speaks for the host.
		if (!r?.parsed.ok || cmd.dynamicContext || !standardProgram(cmd) || !envKeepsReadonly(cmd)) {
			subjects.push({ tool: "bash", cmd, ...fixed });
			continue;
		}
		for (const rc of r.parsed.commands) subjects.push({ tool: "bash", cmd: rc, host: r.host, outer: cmd });
	}
	return { subjects, remotes, transports };
}
