/**
 * SPEC-boundary I.door (T23, D2): where the door lives. DOOR_HOME holds the compiled client (bin/<hash>/guard-door),
 * each session's socket (s/<session8>.sock) and program links (p/<session8>/), and build.log. It is never written by
 * the box or the file tools (NEVER_WRITTEN) and stays readable, so the box can run the client. Review 2, finding 4: each
 * start of a session's doors adds its own instance to session8 (<session8>-<instance>), so a late stop of an earlier start
 * of the same session (resume, reload, a second pi) never removes the live socket, links or markers. Not under ~/.pi: that is
 * hidden from the box. The run markers live in a sibling folder that is not on the never list (the final never deny
 * would beat a marker's allow) and not under a shared writable dir (another session's box could write a marker there).
 */
import { createHash } from "node:crypto";
import path from "node:path";
import { type Env, physical } from "../effects.ts";

/** Relative to home. Also a NEVER_WRITTEN entry (src/box/policy.ts). */
export const DOOR_HOME_REL = ".local/state/pi-guard";
/** Relative to home: run markers, <session8>/<run>/probe, and the control file. */
export const MARKER_HOME_REL = ".local/state/pi-guard-run";

export interface DoorPlaces {
	/** DOOR_HOME. */
	home: string;
	/** Content-addressed builds: bin/<hash>/guard-door. */
	bin: string;
	/** This session's door socket. */
	socket: string;
	/** This session's program links to the client, first in the box PATH. */
	shims: string;
	/** This session's run markers: <markers>/<run>/probe. */
	markers: string;
	/** A file no box may write: a caller that can write it has a sandbox too wide to tell apart (prototype 1). */
	control: string;
	log: string;
}

/**
 * Eight hex chars of the session id's sha256: unique enough per machine, and a session id that shares its first chars
 * with another (UUIDv7 starts with the time) does not share a socket.
 */
export const session8 = (sessionId: string) => createHash("sha256").update(sessionId).digest("hex").slice(0, 8);

export function doorPlaces(env: Pick<Env, "home">, sessionId: string, instance?: string): DoorPlaces {
	const home = physical(env.home) ?? env.home;
	const door = path.join(home, DOOR_HOME_REL);
	const runs = path.join(home, MARKER_HOME_REL);
	const s = instance ? `${session8(sessionId)}-${instance}` : session8(sessionId);
	return {
		home: door,
		bin: path.join(door, "bin"),
		socket: path.join(door, "s", `${s}.sock`),
		shims: path.join(door, "p", s),
		markers: path.join(runs, s),
		control: path.join(runs, "control"),
		log: path.join(door, "build.log"),
	};
}

/** The probe file whose write the relay checks for a call of run runId. */
export const markerOf = (places: Pick<DoorPlaces, "markers">, runId: string) => path.join(places.markers, runId, "probe");

/** T24 D1: the session's job marker folder under markers; it fails RUN_ID, so no client can name it at the relay. */
export const JOB_DIR = ".job";

/** The session marker every boxed run of the session may write (file-write-data only): a session-wide scan finds any job. */
export const jobMarkerOf = (places: Pick<DoorPlaces, "markers">) => path.join(places.markers, JOB_DIR, "probe");

/** The control file no box may write (prototype 1). */
export const controlOf = (places: Pick<DoorPlaces, "control">) => places.control;

/** Door job n's own folder (its marker and control, P3.2); ".dj-" fails RUN_ID. */
export const doorJobDir = (places: Pick<DoorPlaces, "markers">, n: number) => path.join(places.markers, `.dj-${n}`);

/** The session's job record, beside its socket and owner record under DOOR_HOME (T24 D9). */
export const jobRecordOf = (places: Pick<DoorPlaces, "socket">) => places.socket.replace(/\.sock$/, ".jobs");

/** A door job's output log, DOOR_HOME/j/<name>/<id>.log (the box can read it, never write it). */
export const jobLogOf = (places: Pick<DoorPlaces, "home" | "shims">, id: string) => path.join(places.home, "j", path.basename(places.shims), `${id}.log`);

/** The relay's run-id shape (guard-door.c run_ok): one path component, never "." or "..". */
export const RUN_ID = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}$/;

/** sun_path on macOS. */
export const SUN_PATH_MAX = 104;
