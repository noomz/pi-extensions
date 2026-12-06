import type { Env } from "../effects.ts";

/** Why a call is not boxed. */
export type BoxRefusal = "not-bash" | "not-ask" | "stage" | "remote" | "net" | "outside-root" | "needs-outside" | "off";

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
	/** Writable project roots (env.root and its live worktrees), physical. */
	roots: string[];
	/** Roots, scratch (/tmp, $TMPDIR) and, when allowed, build caches. */
	writable: string[];
	/** Paths that must not change; some may not exist yet, so backends must deny creating them: git control paths, code-bearing files and settings dirs in the roots, exec dirs. */
	readOnly: string[];
	/** Lowercase basenames that may not be created inside roots. */
	denyCreate: string[];
	/** Exact paths granted writable, overriding readOnly and denyCreate for that path only. */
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
}

export type BoxVerdict = { ok: true } | { ok: false; why: BoxRefusal };
