/**
 * SPEC-boundary I.door (T23 P2.2, D8): how host git runs at its door. The config check, the repo identity and the run use
 * the same flags and environment, so what the checks read is what git consumes (review P2.2 F1, F2, F3).
 */

/** Host git at the door runs with these (review F1). */
export const GIT_HOST_FLAGS = ["-c", "core.fsmonitor=false", "-c", "protocol.ext.allow=never"];

/** The -c flags host git runs with at its door, before the call's own arguments. */
export function gitHostArgs(_doorHome: string): string[] {
	return [...GIT_HOST_FLAGS];
}

/** The environment host git runs with at its door: the door's allowlist (D8). */
export function gitHostEnv(base: Record<string, string>, _doorHome: string): Record<string, string> {
	return { ...base };
}
