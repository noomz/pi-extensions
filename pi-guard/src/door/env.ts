/** SPEC-boundary I.door (T23, D8): the environment a door program runs with. */

/**
 * D8: the door process's environment, from an allowlist; SSH_AUTH_SOCK for the built-in doors only; for herdr (P2.3) only
 * HERDR_SOCKET_PATH and HERDR_ENV, never HERDR_PANE_ID, HERDR_TAB_ID or HERDR_WORKSPACE_ID: herdr takes a missing target
 * from $HERDR_PANE_ID, which is pi's own pane (review F9).
 */
export function doorEnv(penv: NodeJS.ProcessEnv, o: { builtin?: boolean; herdr?: boolean } = {}): Record<string, string> {
	const out: Record<string, string> = { TERM: "dumb" };
	const keep = ["HOME", "USER", "LOGNAME", "LANG", "PATH", ...(o.builtin ? ["SSH_AUTH_SOCK"] : []), ...(o.herdr ? ["HERDR_SOCKET_PATH", "HERDR_ENV"] : [])];
	for (const [k, v] of Object.entries(penv)) if (v !== undefined && (keep.includes(k) || k.startsWith("LC_"))) out[k] = v;
	return out;
}

/** A PATH with every folder dropped that is relative or that drop says the box can write (D6 (4), for the door program's own lookups). */
export function hostPath(pathVar: string | undefined, drop: (dir: string) => boolean): string {
	return (pathVar ?? "")
		.split(":")
		.filter((d) => d !== "" && d.startsWith("/") && !drop(d))
		.join(":");
}
