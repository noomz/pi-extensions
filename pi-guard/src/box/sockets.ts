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

/** herdr's client socket beside its server socket (herdr src/server/socket_paths.rs: herdr.sock -> herdr-client.sock). */
const herdrClient = (p: string) => (p.endsWith(".sock") ? `${p.slice(0, -5)}-client.sock` : undefined);

/**
 * Why the socket at p gets no session answer (the card offers only a door per call, or No), or undefined. herdr's socket
 * (under ~/.config/herdr, and the one $HERDR_SOCKET_PATH or $HERDR_SOCKET names, with its client socket), sockets under
 * the IPC dirs, pi-guard's door home and marker root, docker, colima, OrbStack and Docker Desktop, tmux, and anything
 * hidden, never listed, person only or secret named. Compared over every spelling, folded (APFS).
 */
export function socketDoorOnly(p: string, env: Env, penv: NodeJS.ProcessEnv = process.env): string | undefined {
	if (!path.isAbsolute(p)) return "no socket path";
	const home = physical(env.home) ?? env.home;
	const named = [penv.HERDR_SOCKET_PATH, penv.HERDR_SOCKET].filter((x): x is string => !!x && path.isAbsolute(x));
	const exact = [...named, ...named.flatMap((x) => herdrClient(x) ?? []), "/var/run/docker.sock"];
	const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
	const groups: [string, string[]][] = [
		["herdr's socket", [path.join(home, ".config/herdr")]],
		["an IPC folder the box hides", ipcDirs(penv)],
		["pi-guard's own door", [path.join(home, DOOR_HOME_REL), path.join(home, MARKER_HOME_REL)]],
		["a container engine's socket", DOOR_ONLY_HOME.slice(3).map((r) => path.join(home, r))],
		["a tmux socket", [...(penv.TMUX_TMPDIR && path.isAbsolute(penv.TMUX_TMPDIR) ? [penv.TMUX_TMPDIR] : []), ...(uid === undefined ? [] : [`/tmp/tmux-${uid}`, `/private/tmp/tmux-${uid}`])]],
		["a hidden path", [...fixedHidden({ ...env, home }), ...configuredHidden(env, penv)]],
	];
	const ps = spellings(p);
	const keys = [...new Set([...ps, ...ps.map(foldName)])];
	const hit = (dirs: string[]) => {
		const ds = dirs.flatMap((d) => [d, physical(d) ?? d]).flatMap((d) => [d, foldName(d)]);
		return keys.some((k) => ds.some((d) => within(k, d)));
	};
	if (hit(exact)) return "a service socket only a door may reach";
	for (const [why, dirs] of groups) if (hit(dirs)) return why;
	if (keys.some((k) => /\/tmux-\d+(?:\/|$)/.test(k))) return "a tmux socket";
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
	o: { resolve: (prog: string) => string | undefined; boxWritable: (p: string) => boolean; refused: (name: string) => boolean; noPlain: ReadonlySet<string> },
): string | undefined {
	if (!/^[A-Za-z0-9._+-]+$/.test(processName) || processName.length >= COMM_MAX || processName.startsWith(".")) return undefined;
	const real = o.resolve(processName);
	if (!real || o.boxWritable(real)) return undefined;
	const names = [processName.toLowerCase(), path.basename(real).toLowerCase()];
	if (names.some((n) => o.refused(n) || o.noPlain.has(n))) return undefined;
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
	if (!socketRecord(rec)) return undefined;
	if (!rec.attributed) return { told: "not attributed to this run", refused: rec.target };
	const doorOnly = socketDoorOnly(rec.target, env, penv);
	const door = dialer(rec.process);
	return { kind: "socket", path: rec.target, refused: rec.target, session: doorOnly === undefined, ...(doorOnly ? { doorOnly } : {}), ...(door ? { door } : {}) };
}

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
	return [...new Set(answered)].filter((p) => path.isAbsolute(p) && !p.includes("\n") && !p.includes('"') && socketDoorOnly(p, env, penv) === undefined);
}
