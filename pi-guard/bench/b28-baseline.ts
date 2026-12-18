/**
 * Codex review 2, C15: aeb7e07's wall-answer kinds, for the B28 replay to rebuild baseline history as aeb7e07 did.
 * Copied from aeb7e07 src/box/walls.ts (wallTarget, verifyWall, wallKinds, answerKinds): wallKinds left src with B28,
 * and src's wallTarget has since gained review F9's person-only check. aeb7e07 guard.ts:1149 looked a candidate's
 * history up under wallKinds (no evidence needed); :1111 and :1238 recorded answers under the verified kinds
 * (answerKinds; a wall card's verifiedTargets are those same kinds, and it never showed with a network wall).
 *
 * The session log keeps no BoxPolicy, only the run roots, so baselinePolicy rebuilds the part these read: the roots,
 * no exact grants, and each root's git control paths as read-only (buildPolicy's readOnly also holds exec and PATH
 * dirs and never-written entries, which no wall inside a root names). Paths compare as physical() spells them, roots
 * included, so a recorded path that resolves through /System/Volumes/Data still falls under its root.
 */
import path from "node:path";
import { gitControlPaths, protectedRel } from "../src/code-bearing.ts";
import { pathKind } from "../src/box/walls.ts";
import type { Wall } from "../src/box/types.ts";
import { type Env, isGuardPath, isSecretPath, physical, within } from "../src/effects.ts";

export interface BaselinePolicy {
	roots: string[];
	allowExact: string[];
	readOnly: string[];
}

export interface BaselineRecord {
	walls: readonly Wall[];
	policy: BaselinePolicy;
}

const atOrUnder = (p: string, dir: string) => p === dir || within(p, dir);

/** The policy part aeb7e07's wall checks read, from a run's logged roots. */
export function baselinePolicy(roots: readonly string[], env: Env): BaselinePolicy {
	const phys = [...new Set(roots.map((r) => physical(r) ?? r))];
	return { roots: phys, allowExact: [], readOnly: phys.flatMap((r) => gitControlPaths(r, env)) };
}

/** aeb7e07 walls.ts wallTarget: every check of verifyWall except the kernel evidence. */
export function wallTarget(w: Wall, policy: BaselinePolicy, env: Env): { kind: string; path: string } | undefined {
	if (w.kind !== "path" || (w.op !== "write" && w.op !== "create") || !path.isAbsolute(w.path)) return undefined;
	const p = physical(w.path);
	if (!p) return undefined;
	const root = policy.roots.find((r) => p !== r && within(p, r));
	if (!root) return undefined;
	if ([w.path, p].some((x) => isSecretPath(x, env) || isGuardPath(x, env))) return undefined;
	const named = protectedRel(path.relative(root, p));
	if (!named && !gitControlPaths(root, env).some((g) => atOrUnder(p, g))) return undefined;
	if (policy.allowExact.includes(p)) return undefined;
	const denied = named || policy.readOnly.some((r) => atOrUnder(p, r));
	return denied ? { kind: pathKind(p, root), path: p } : undefined;
}

/** aeb7e07 walls.ts verifyWall: a grantable target, only when every check holds and the kernel recorded the attempt. */
export function verifyWall(w: Wall, policy: BaselinePolicy, env: Env): { kind: string; path: string } | undefined {
	return w.kind === "path" && w.evidence ? wallTarget(w, policy, env) : undefined;
}

/** aeb7e07 walls.ts wallKinds: "network", and the kind of each wall that would be grantable given evidence. */
export function wallKinds(rec: BaselineRecord, env: Env): string[] {
	const out = new Set<string>();
	for (const w of rec.walls) {
		if (w.kind === "network") out.add("network");
		const t = wallTarget(w, rec.policy, env);
		if (t) out.add(t.kind);
	}
	return [...out];
}

/** aeb7e07 walls.ts answerKinds: "network", and only walls with kernel evidence. Output text never teaches. */
export function answerKinds(rec: BaselineRecord, env: Env): string[] {
	const out = new Set<string>();
	for (const w of rec.walls) {
		if (w.kind === "network") out.add("network");
		const t = verifyWall(w, rec.policy, env);
		if (t) out.add(t.kind);
	}
	return [...out];
}
