/**
 * SPEC-boundary I.door, I.wall, V20, V21, V32, V33 (T23 P2.4): the socket card. A boxed run's refused connect to a unix
 * socket is a wall whose kernel record names the socket's real path (probed, bench/RESULTS.md "P2.4 Step 0"). A card on
 * it may let the box talk to that one socket for the session (one path-literal allow after both network denies), or run
 * the dialing program at a plain door, asked each call. Sockets that reach a service trusted with more than the box
 * (herdr, an ssh or gpg agent, docker, tmux, pi-guard's own doors) are door only: the session answer is never offered,
 * never replayed and never written into a profile (socketDoorOnly, applied at the card, the replay and buildPolicy).
 */
import path from "node:path";
import { DOOR_HOME_REL, MARKER_HOME_REL } from "../door/places.ts";
import { type Env, foldName, isSecretPath, physical, spellings, within } from "../effects.ts";
import { configuredHidden, fixedHidden, neverListEntry, personOnly } from "./policy.ts";
import type { DenialRecord } from "./types.ts";

/** Dirs holding sockets that reach other processes (BoxPolicy.ipcHidden): /run, /var/run, $XDG_RUNTIME_DIR, the dir of $SSH_AUTH_SOCK. */
export function ipcDirs(penv: NodeJS.ProcessEnv): string[] {
	return ["/run", "/var/run", penv.XDG_RUNTIME_DIR, penv.SSH_AUTH_SOCK && path.dirname(penv.SSH_AUTH_SOCK)].filter((d): d is string => !!d && path.isAbsolute(d));
}

/** Folders under home whose sockets are door only (Open question 15; review F10c). */
const DOOR_ONLY_HOME = [".config/herdr", DOOR_HOME_REL, MARKER_HOME_REL, ".docker", ".colima", ".orbstack", "Library/Containers/com.docker.docker"];

/**
 * herdr's client socket beside its API socket (herdr src/server/socket_paths.rs derive_client_socket_from_api_socket:
 * the file stem, then -client.sock: herdr.sock -> herdr-client.sock, custom-api -> custom-api-client.sock).
 */
const herdrClient = (p: string) => path.join(path.dirname(p), `${path.parse(p).name || "herdr"}-client.sock`);

/** Codex P2.4 #8: a socket path a profile cannot carry as one literal: relative, or holding a quote, a backslash, or a control, format or separator character. */
export const socketPathUnusable = (p: string) => !path.isAbsolute(p) || /["\\\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(p);

const abs = (x: string | undefined): x is string => !!x && path.isAbsolute(x) && !x.includes("\0");

/**
 * T23 P2.4 review (Gemini P2.3 brief, Codex P2.4 #1): the sockets of the terminal and multiplexer that host pi, read from
 * pi's own environment (never a list of file names): each socket a variable names, by that program's own naming rule.
 * exact: these paths; dirs: everything under them; names: a socket of this name in any folder; siblings: a path in the
 * same folder whose name differs only in a trailing instance number (another kitty, wezterm or alacritty of the same
 * user). TMUX (socket,pid,index), KITTY_LISTEN_ON (unix:path, kitty appends -pid), WEZTERM_UNIX_SOCKET (its wezterm
 * folder), ALACRITTY_SOCKET, NVIM, STY (screen's socket name; SCREENDIR its folder), HERDR_SOCKET_PATH, HERDR_SOCKET and
 * HERDR_CLIENT_SOCKET_PATH (with herdr's client socket), ZELLIJ (zellij-<uid> under $TMPDIR).
 */
export function terminalSockets(penv: NodeJS.ProcessEnv): { exact: string[]; dirs: string[]; names: string[]; siblings: string[] } {
	const exact: string[] = [];
	const dirs: string[] = [];
	const names: string[] = [];
	const siblings: string[] = [];
	const herdrApi = [penv.HERDR_SOCKET_PATH, penv.HERDR_SOCKET].filter(abs);
	exact.push(...herdrApi, ...herdrApi.map(herdrClient));
	if (abs(penv.HERDR_CLIENT_SOCKET_PATH)) exact.push(penv.HERDR_CLIENT_SOCKET_PATH);
	const tmux = penv.TMUX?.split(",")[0];
	if (abs(tmux)) exact.push(tmux);
	const kitty = penv.KITTY_LISTEN_ON?.startsWith("unix:") ? penv.KITTY_LISTEN_ON.slice(5) : undefined;
	if (abs(kitty)) {
		exact.push(kitty);
		siblings.push(kitty);
		const base = kitty.replace(/-\d+$/, "");
		if (base !== kitty) exact.push(base);
	}
	if (abs(penv.WEZTERM_UNIX_SOCKET)) {
		exact.push(penv.WEZTERM_UNIX_SOCKET);
		siblings.push(penv.WEZTERM_UNIX_SOCKET);
		const dir = path.dirname(penv.WEZTERM_UNIX_SOCKET);
		if (path.basename(dir) === "wezterm") dirs.push(dir);
	}
	for (const x of [penv.ALACRITTY_SOCKET, penv.NVIM].filter(abs)) exact.push(x), siblings.push(x);
	if (penv.STY && /^[^/\0]+$/.test(penv.STY)) names.push(penv.STY);
	if (abs(penv.SCREENDIR) && penv.STY) dirs.push(penv.SCREENDIR);
	const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
	if (penv.ZELLIJ !== undefined && uid !== undefined) for (const t of new Set([penv.TMPDIR, "/tmp", "/private/tmp"].filter(abs))) dirs.push(path.join(t, `zellij-${uid}`));
	return { exact, dirs, names, siblings };
}

/** Another instance of the same program: same folder, the name up to a trailing number equal (kitty-123, kitty-999). */
function siblingOf(k: string, s: string): boolean {
	if (path.dirname(k) !== path.dirname(s)) return false;
	const stem = (n: string) => n.replace(/\d+(\.sock)?$/, "");
	const a = path.basename(k);
	const b = path.basename(s);
	return /\d+(\.sock)?$/.test(a) && /\d+(\.sock)?$/.test(b) && stem(a) === stem(b) && stem(b) !== "";
}

/**
 * Why the socket at p gets no session answer (the card offers only a door per call, or No), or undefined. herdr's socket
 * (under ~/.config/herdr, and the one $HERDR_SOCKET_PATH or $HERDR_SOCKET names, with its client socket), sockets under
 * the IPC dirs, pi-guard's door home and marker root, docker, colima, OrbStack and Docker Desktop, tmux, and anything
 * hidden, never listed, person only or secret named. Compared over every spelling, folded (APFS).
 */
export function socketDoorOnly(p: string, env: Env, penv: NodeJS.ProcessEnv = process.env): string | undefined {
	if (!path.isAbsolute(p)) return "no socket path";
	// Codex P2.4 #8: one eligibility for the card, the replay and the profile: a path the profile cannot name is door only.
	if (socketPathUnusable(p)) return "a path the sandbox profile cannot name";
	const home = physical(env.home) ?? env.home;
	const term = terminalSockets(penv);
	const exact = [...term.exact, "/var/run/docker.sock"];
	const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
	const groups: [string, string[]][] = [
		// herdr: $XDG_CONFIG_HOME/herdr, else its platform config dir (~/.config/herdr on macOS; herdr src/config/io.rs), sessions too.
		["herdr's socket", [path.join(home, ".config/herdr"), ...(penv.XDG_CONFIG_HOME && path.isAbsolute(penv.XDG_CONFIG_HOME) ? [path.join(penv.XDG_CONFIG_HOME, "herdr")] : [])]],
		["an IPC folder the box hides", ipcDirs(penv)],
		["pi-guard's own door", [path.join(home, DOOR_HOME_REL), path.join(home, MARKER_HOME_REL)]],
		["a container engine's socket", DOOR_ONLY_HOME.slice(3).map((r) => path.join(home, r))],
		["a tmux socket", [...(penv.TMUX_TMPDIR && path.isAbsolute(penv.TMUX_TMPDIR) ? [penv.TMUX_TMPDIR] : []), ...(uid === undefined ? [] : [`/tmp/tmux-${uid}`, `/private/tmp/tmux-${uid}`])]],
		["a socket of the terminal that hosts pi", term.dirs],
		["a hidden path", [...fixedHidden({ ...env, home }), ...configuredHidden(env, penv)]],
	];
	const ps = spellings(p);
	const keys = [...new Set([...ps, ...ps.map(foldName)])];
	const hit = (dirs: string[]) => {
		const ds = dirs.flatMap((d) => [d, physical(d) ?? d]).flatMap((d) => [d, foldName(d)]);
		return keys.some((k) => ds.some((d) => within(k, d)));
	};
	if (hit(exact)) return "a service socket only a door may reach";
	if (keys.some((k) => term.names.includes(path.basename(k)))) return "a socket of the terminal that hosts pi";
	const sib = term.siblings.flatMap((s) => [s, physical(s) ?? s]);
	if (keys.some((k) => sib.some((s) => siblingOf(k, s)))) return "a socket of the terminal that hosts pi";
	for (const [why, dirs] of groups) if (hit(dirs)) return why;
	if (keys.some((k) => /\/tmux-\d+(?:\/|$)/.test(k))) return "a tmux socket";
	// herdr's server and client sockets by name, wherever a session or an override put them.
	if (keys.some((k) => /^herdr(?:-client)?\.sock$/i.test(path.basename(k)))) return "herdr's socket";
	const never = ps.map((x) => neverListEntry(x, env)).find((x) => x);
	if (never) return `never list: ${never.entry}`;
	if (personOnly(p, env) !== undefined || ps.some((x) => isSecretPath(x, env, true))) return "a path only a person may open";
	return undefined;
}

/** SPEC-boundary I.wall (T23 P2.4): the card one socket record gives. session: offered; door: the program a plain door may run. */
export type SocketAsk = { kind: "socket"; path: string; refused: string; session: boolean; doorOnly?: string; door?: string };

/** Longest process name a kernel record may carry whole: a name this long may be cut short (p_comm). */
const COMM_MAX = 15;

/**
 * Review F10d: the program "door per call" would run for a record's process name, or undefined (then the card does not
 * offer it): the name may be truncated, is not found on the host PATH outside the box's folders, the box can write it,
 * it is a refused door program, a built-in door program (no plain door), or already has a link (it asks at its door now).
 */
export function socketDialer(
	processName: string,
	o: { resolve: (prog: string) => string | undefined; boxWritable: (p: string) => boolean; refused: (name: string) => boolean; noPlain: (name: string) => boolean },
): string | undefined {
	if (!/^[A-Za-z0-9._+-]+$/.test(processName) || processName.length >= COMM_MAX || processName.startsWith(".")) return undefined;
	const real = o.resolve(processName);
	if (!real || o.boxWritable(real)) return undefined;
	const names = [processName.toLowerCase(), path.basename(real).toLowerCase()];
	if (names.some((n) => o.refused(n) || o.noPlain(n))) return undefined;
	return processName;
}

/** A record of a refused connect to a unix socket (Seatbelt names the socket's real path; an IP target is "remote:*:443"). */
export const socketRecord = (r: DenialRecord) => r.op === "network-outbound" && typeof r.target === "string" && path.isAbsolute(r.target) && !r.target.includes("\0");

/**
 * SPEC-boundary I.wall, V32, V20 (T23 P2.4): the socket card of one record, or told; undefined when the record is no
 * socket record. A card only from a record the kernel tagged with this run's mark; the session answer names that one
 * path and is never offered for a door-only socket; a door per call only for a program socketDialer names.
 */
export function socketAsk(rec: DenialRecord, env: Env, penv: NodeJS.ProcessEnv, dialer: (processName: string) => string | undefined = () => undefined): SocketAsk | { told: string; refused: string } | undefined {
	const socket = socketRecord(rec);
	const doorOnly = socket && rec.attributed ? socketDoorOnly(rec.target, env, penv) : undefined;
	const door = socket && rec.attributed ? dialer(rec.process) : undefined;
	const v = socketFromFacts({ socket, attributed: rec.attributed, doorOnly: doorOnly !== undefined, dialer: door !== undefined });
	if (v.ask === "none") return undefined;
	if (v.ask === "told") return { told: "not attributed to this run", refused: rec.target };
	return { kind: "socket", path: rec.target, refused: rec.target, session: v.session, ...(doorOnly ? { doorOnly } : {}), ...(door && v.door ? { door } : {}) };
}

/**
 * The facts socketAsk decides on (Decide.dfy SocketFacts models them as free booleans; test/dafny.test.ts replays
 * socketFromFacts against Decide.SocketAskOf): a socket record, attributed to this run, a door-only socket, a dialer a
 * plain door may run.
 */
export interface SocketFacts {
	socket: boolean;
	attributed: boolean;
	doorOnly: boolean;
	dialer: boolean;
}
export const SOCKET_FACTS = ["socket", "attributed", "doorOnly", "dialer"] as const;

/** SPEC-boundary V32, V20, I.door (T23 P2.4): no card for no socket record, told when unattributed, else a card whose session offer needs a socket that is not door only. */
export function socketFromFacts(f: SocketFacts): { ask: "none" | "told" | "card"; session: boolean; door: boolean } {
	if (!f.socket) return { ask: "none", session: false, door: false };
	if (!f.attributed) return { ask: "told", session: false, door: false };
	return { ask: "card", session: !f.doorOnly, door: f.dialer };
}

/** SPEC-boundary V20 (T23 P2.4; Decide.SocketAllowed): a socket is allowed in a profile only when answered for the session, not door per call, and not door only. */
export const socketAllowFromFacts = (f: { answered: boolean; doorAnswer: boolean; doorOnly: boolean }) => f.answered && !f.doorAnswer && !f.doorOnly;

/** V20, V33: a socket answer's key (crossingKey's socket kind). */
export const socketKey = (p: string) => `socket:${p}`;

/**
 * Review F14a, Open question 23: a socket session answer read back from the branch still holds only when its key names
 * its path and the card would offer the session answer for it now (never a door-only socket, whatever the file says).
 */
export function replayableSocket(a: { key: string; path: string }, env: Env, penv: NodeJS.ProcessEnv = process.env): boolean {
	return path.isAbsolute(a.path) && a.key === socketKey(a.path) && socketDoorOnly(a.path, env, penv) === undefined;
}

/** V20: the socket allows a profile may carry: the answered paths, absolute, deduplicated, never a door-only one. */
export function socketAllows(answered: readonly string[], env: Env, penv: NodeJS.ProcessEnv = process.env): string[] {
	return [...new Set(answered)].filter((p) => socketAllowFromFacts({ answered: true, doorAnswer: false, doorOnly: socketDoorOnly(p, env, penv) !== undefined }));
}
