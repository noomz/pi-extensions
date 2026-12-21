import type { Env } from "../effects.ts";
import type { Scratch } from "./scratch.ts";

/** Why a call is not boxed. */
export type BoxRefusal = "not-bash" | "not-ask" | "stage" | "remote" | "net" | "outside-root" | "needs-outside" | "host-only" | "off";

export interface BoxCtx {
	env: Env;
	cwd: string;
	/** The session has not turned boxing off. */
	enabled: boolean;
	/** This exact command already hit a wall in the box (spec §6). */
	needsOutside: (command: string) => boolean;
}

/** What the sandbox lets a boxed command touch (spec §8, §12, §14). Backends turn it into Seatbelt or bubblewrap rules. */
export interface BoxPolicy {
	/** The user's home, physical. Secret basename patterns apply under it and under the roots. */
	home: string;
	/**
	 * Writable folders of the run (env.root and its live worktrees; on Seatbelt every writable Boundary folder, session
	 * answers included), physical. Code-bearing names under them (protectedRel) are read-only by rule; the link and stamp
	 * walks after a run cover them.
	 */
	roots: string[];
	/** The roots a checkpoint can undo (T22, G7): a session folder outside the repos (undo: false) is never checkpointed. */
	checkpointRoots: string[];
	/** The folder pi started in and its live worktrees, physical: secret patterns apply there even when a run's roots are repos inside it. */
	project: string[];
	/** Roots, scratch (/tmp, $TMPDIR) and either the scratch volume's tmp and cache dirs or, when allowed, build caches. */
	writable: string[];
	/**
	 * /tmp and the system temp dir when a scratch volume is set. They get the roots' name and secret rules; /tmp is then
	 * not writable at all (a folder moved there would stay on the roots' volume). Empty without one.
	 */
	shared: string[];
	/** macOS: the volume the run's TMPDIR and caches live on (scratch.ts). Undefined on Linux and remote hosts. */
	scratch?: Scratch;
	/** Paths that must not change; some may not exist yet, so backends must deny creating them: git control paths, a worktree's .git file, exec dirs. */
	readOnly: string[];
	/**
	 * SPEC-boundary I.never, V37 (T22): the never-written entries (paths pi loads code from included), exec dirs and $PATH
	 * dirs, also in readOnly. A backend that orders rules denies them after every allow (exact grants, session folders).
	 */
	never: string[];
	/** The readOnly entries that are dirs (exec dirs, $PATH dirs, hooks dirs). A backend may create a missing one empty to protect it; never a file-type entry. */
	readOnlyDirs?: string[];
	/** Exact paths granted writable, overriding readOnly and protected names for that path only. */
	allowExact: string[];
	/** Dirs and files that read as empty or not found. */
	hidden: string[];
	/** Basename patterns for backends that can match by regex. */
	hiddenPatterns: RegExp[];
	/** Dirs holding sockets that reach other processes: /run, /var/run, $XDG_RUNTIME_DIR, the dir of $SSH_AUTH_SOCK. */
	ipcHidden: string[];
	/** Env var names removed from the boxed process. */
	stripEnv: string[];
	network: "none";
	/**
	 * SPEC-boundary I.door (T23, Seatbelt only): the session's door socket the run may connect to, the run's marker it may
	 * write (the relay's caller check), the folder of every session's markers (no read, no other write: review F3), the
	 * program links put first on its PATH, and how long the client waits for a frame. Absent: doors off (or bwrap), and the
	 * profile is as before T23.
	 */
	door?: { socket: string; marker: string; markerRoot: string; shims: string; waitMs: number };
	/**
	 * SPEC-boundary I.job (T24, D1, Seatbelt only): the run's marker and the session's job marker, both file-write-data only
	 * (pre-created 0400: the write itself fails by file mode, while sandbox_check, which reads the profile, still says
	 * writable), and the folder of every session's markers (no read, no other write). guard-door --scan finds a process
	 * left by any run of the session by the session marker, and by the run's own marker which call started it. Absent:
	 * jobs off, and the profile is as before T24.
	 */
	jobs?: { marker: string; session: string; markerRoot: string };
	/**
	 * SPEC-boundary I.door, V20 (T23 P2.4, Seatbelt only): unix sockets the person let the box talk to for the session, one
	 * path-literal allow each after both network denies. Never a door-only socket (socketAllows, src/box/sockets.ts).
	 */
	sockets?: string[];
}

/** A wall a boxed run may have hit, read from its output. Candidates only: a grant needs verification first (spec §14). */
export type Wall =
	| { kind: "network" }
	/** evidence: the kernel's own record of the attempt (applyOverlay's held list, or the macOS sandbox log). Output text never sets it. */
	| { kind: "path"; path: string; op: "write" | "create" | "read"; evidence?: "overlay" | "sandbox-log" }
	/** unknown: an EPERM line naming no path; the sandbox log says what it was, and replaces it (spec §14). by: the program it refused. */
	| { kind: "other"; text: string; unknown?: true; by?: string };

export interface Wrapped {
	/** The shell string to run in place of the original command. */
	command: string;
	/** Removes the per-run files wrap wrote. */
	cleanup(): void;
	mode: "in-place" | "overlay";
	overlay?: { root: string; upper: string; work: string }[];
}

export interface WrapOptions {
	/** e.g. "/bin/bash" */
	shell: string;
	/** pi's shellCommandPrefix, run inside the box before the command. */
	prefix?: string;
	/** Names the per-run files, e.g. the tool call id. */
	runId: string;
}

/** The shell a boxed command runs with, and whether it can run a heredoc in the box (macOS bash 3.2 cannot: /tmp). */
export interface BoxShell {
	path: string;
	heredoc: boolean;
}

/** A backend whose self-test names no shell: /bin/bash, with /tmp writable in the box (bwrap). */
export const DEFAULT_SHELL: BoxShell = { path: "/bin/bash", heredoc: true };

export interface BoxBackend {
	name: "seatbelt" | "bwrap" | "fake";
	available(): boolean;
	wrap(command: string, cwd: string, policy: BoxPolicy, opts: WrapOptions): Wrapped;
	/** Candidates only; Task 7 verifies before any grant. Relative paths are as printed, relative to the run's cwd. */
	walls(output: string, policy: BoxPolicy): Wall[];
	/** shell: the shell boxed commands run with this session; absent means DEFAULT_SHELL. */
	selfTest(policy: BoxPolicy, probeDir: string): Promise<{ ok: boolean; detail: string; shell?: BoxShell }>;
	/**
	 * Starts watching the kernel's denial records for one run (macOS: a per-run `log stream`). Undefined when the watch
	 * could not start or was not ready in time: the run's walls then have no evidence (fail closed).
	 */
	watch?(): Promise<DenialWatch | undefined>;
}

/**
 * A denial the kernel recorded: process, operation, path ("" when the record names none, as forbidden-exec-sugid) and,
 * when the record has one, its time in ms since the epoch. mark is the message of the deny rule that matched (markOf the
 * run's id), when the record carries one. kernel: the record came from the kernel's Sandbox kext (processID 0, image
 * /kernel, sender .../Sandbox); absent means not proven. Both feed attribution only (SPEC-decidable I.record).
 */
export interface Denial {
	process: string;
	pid: number;
	op: string;
	path: string;
	time?: number;
	mark?: string;
	kernel?: boolean;
	/** Gemini review 2, G2-4: the watch folded this many identical records into this one (time is the first's), when more than one. */
	count?: number;
	/** The last folded record's time, when it differs from time. */
	lastTime?: number;
}

export interface DenialWatch {
	/**
	 * Waits settleMs (default 300 ms) for late records, stops the watcher and returns every record it kept: write and
	 * network denials for the walls, and marked or setuid records for the log only (T21).
	 */
	collect(settleMs?: number): Promise<Denial[]>;
	/** Stops the watcher. Safe to call more than once. */
	stop(): void;
	/**
	 * Records were dropped: log-only ones past the watch's cap (Gemini review G9), distinct wall records past theirs, or
	 * collect returned before the stopped stream drained (Codex review 2, C10, C11).
	 */
	readonly truncated?: boolean;
}

/**
 * A kernel record logged beside a boxed run's walls (SPEC-boundary T21): a refused read, exec, Mach lookup or write.
 * Never a wall, a card or text for the agent. attributed: the kernel tagged it with this run's own mark; false for
 * another box's record in the same window and for a setuid exec (its record names no run).
 */
export interface DenialRecord {
	op: string;
	target: string;
	process: string;
	attributed: boolean;
	/** Gemini review G9: how many records of the run had these four fields, when more than one. */
	count?: number;
}

export type BoxVerdict = { ok: true } | { ok: false; why: BoxRefusal };