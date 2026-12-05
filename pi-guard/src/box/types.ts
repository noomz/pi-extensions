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

export type BoxVerdict = { ok: true } | { ok: false; why: BoxRefusal };
