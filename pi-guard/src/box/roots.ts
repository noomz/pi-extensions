import fs from "node:fs";
import path from "node:path";
import { type Env, gitDirs, liveRoots, physical, within, writeTargets } from "../effects.ts";
import type { SimpleCommand } from "../parse.ts";

const real = (p: string) => physical(p) ?? p;
const DIR_CHANGERS = new Set(["cd", "pushd", "popd"]);

/** The nearest dir at or above p, up to top, that holds a .git entry (a repo or a linked worktree). */
function repoTop(p: string, top: string): string | undefined {
	for (let d = p; within(d, top); d = path.dirname(d)) if (fs.existsSync(path.join(d, ".git"))) return d;
	return undefined;
}

/** The nearest dir at or above p that holds a .git entry (a repo or a linked worktree), or undefined. */
export function repoTopOf(p: string): string | undefined {
	for (let d = p; ; d = path.dirname(d)) {
		if (fs.existsSync(path.join(d, ".git"))) return d;
		if (d === path.dirname(d)) return undefined;
	}
}

/** Some dir at or above p holds a .git entry. */
export const inRepo = (p: string): boolean => repoTopOf(p) !== undefined;

export type RunRoots = { ok: true; roots: string[] } | { ok: false; why: string };

/**
 * The roots a boxed run is boxed to, physical: the repo holding each command's cwd and each write target, inside the
 * folder pi started in (env.root) or one of its live worktrees. Started in a repo, an unknown cwd, an unparsed call or a
 * path in no repo below it falls back to env.root with its live worktrees. Started in a folder that is in no repo, a cwd
 * in no repo adds nothing, and a write target in no repo or an unknown cwd is refused: no checkpoint could hold it.
 */
export function runRoots(env: Env, commands: SimpleCommand[] | undefined): RunRoots {
	if (env.boundaryFolders) return boundaryRoots([...new Set(env.boundaryFolders.map(real))], env, commands);
	const start = real(env.root);
	const live = [...new Set(liveRoots(env).map(real))];
	const whole = () => ({ ok: true as const, roots: [...new Set([start, ...live])] });
	const umbrella = !inRepo(start);
	const unknown = { ok: false as const, why: "pi-guard cannot tell which repo it runs in" };
	if (!commands?.length) return umbrella ? unknown : whole();
	const out = new Set<string>();
	for (const c of commands) {
		// Changing dir runs nothing where it stands: the next command's cwd says where the work happens.
		if (DIR_CHANGERS.has(c.program)) continue;
		// git -C, --git-dir and --work-tree name the repo git works in, like a cd (trial 01a2637e).
		const here = c.program === "git" ? gitDirs(c, env) : [c.cwd];
		if (here.includes(null)) return umbrella ? unknown : whole();
		for (const [p, writes] of [...here.map((d) => [d, false] as const), ...writeTargets(c, env).map((t) => [t, true] as const)] as const) {
			if (p === null) continue;
			const at = real(p);
			const base = [start, ...live].find((t) => within(at, t));
			if (!base) continue;
			const repo = repoTop(at, base);
			if (repo && repo !== start) out.add(repo);
			else if (!umbrella) return whole();
			else if (writes) return { ok: false, why: `it writes ${p}, which is in no git repo` };
		}
	}
	return out.size || umbrella ? { ok: true, roots: [...out] } : whole();
}

/**
 * T22 (G7): under a Boundary the roots are the session's folders (or the repo inside one) that hold a command's cwd or a
 * write target; all of them when a cwd is unknown or the call did not parse. Never a refusal: a write outside every
 * folder adds nothing, so it runs in a box that cannot write there and walls.
 */
function boundaryRoots(folders: string[], env: Env, commands: SimpleCommand[] | undefined): RunRoots {
	const all = { ok: true as const, roots: folders };
	if (!commands?.length) return all;
	const out = new Set<string>();
	for (const c of commands) {
		if (DIR_CHANGERS.has(c.program)) continue;
		const here = c.program === "git" ? gitDirs(c, env) : [c.cwd];
		if (here.includes(null)) return all;
		for (const p of [...here, ...writeTargets(c, env)]) {
			if (p === null) continue;
			const at = real(p);
			const base = folders.find((f) => within(at, f));
			if (base) out.add(repoTop(at, base) ?? base);
		}
	}
	return { ok: true, roots: [...out] };
}

/**
 * The dirs the call's commands may run in, physical: each command's cwd after cd, and git's -C, --git-dir and --work-tree;
 * the parser's main copies first, then the copies for a cd that failed. Empty when any is unknown. For reading output
 * only (relative paths in it); roots come from runRoots.
 */
export function workDirs(env: Env, commands: SimpleCommand[] | undefined): string[] {
	const main = new Set<string>();
	const alt = new Set<string>();
	for (const c of commands ?? []) {
		if (DIR_CHANGERS.has(c.program)) continue;
		for (const d of c.program === "git" ? gitDirs(c, env) : [c.cwd]) {
			if (d === null) return [];
			(c.alt ? alt : main).add(real(d));
		}
	}
	return [...new Set([...main, ...alt])];
}
