import fs from "node:fs";
import path from "node:path";
import { type Env, liveRoots, physical, within, writeTargets } from "../effects.ts";
import type { SimpleCommand } from "../parse.ts";

const real = (p: string) => physical(p) ?? p;
const DIR_CHANGERS = new Set(["cd", "pushd", "popd"]);

/** The nearest dir at or above p, up to top, that holds a .git entry (a repo or a linked worktree). */
function repoTop(p: string, top: string): string | undefined {
	for (let d = p; within(d, top); d = path.dirname(d)) if (fs.existsSync(path.join(d, ".git"))) return d;
	return undefined;
}

/**
 * The roots a boxed run is boxed to, physical: the repo holding each command's cwd and each write target, inside the
 * folder pi started in (env.root) or one of its live worktrees. An unknown cwd, an unparsed call, or a path in no repo
 * there falls back to env.root with its live worktrees, as before per-run roots.
 */
export function runRoots(env: Env, commands: SimpleCommand[] | undefined): string[] {
	const start = real(env.root);
	const live = [...new Set(liveRoots(env).map(real))];
	const out = new Set<string>();
	let fallback = !commands?.length;
	for (const c of commands ?? []) {
		// Changing dir runs nothing where it stands: the next command's cwd says where the work happens.
		if (DIR_CHANGERS.has(c.program)) continue;
		if (c.cwd === null) fallback = true;
		for (const p of [c.cwd, ...writeTargets(c, env)]) {
			if (p === null) continue;
			const at = real(p);
			const base = [start, ...live].find((t) => within(at, t));
			if (!base) continue;
			const repo = repoTop(at, base);
			if (repo) out.add(repo);
			else fallback = true;
		}
	}
	if (fallback || !out.size || out.has(start)) for (const r of [start, ...live]) out.add(r);
	return [...out];
}
