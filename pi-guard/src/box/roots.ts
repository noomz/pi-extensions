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

/** Some dir at or above p holds a .git entry. */
function inRepo(p: string): boolean {
	for (let d = p; ; d = path.dirname(d)) {
		if (fs.existsSync(path.join(d, ".git"))) return true;
		if (d === path.dirname(d)) return false;
	}
}

export type RunRoots = { ok: true; roots: string[] } | { ok: false; why: string };

/**
 * The roots a boxed run is boxed to, physical: the repo holding each command's cwd and each write target, inside the
 * folder pi started in (env.root) or one of its live worktrees. Started in a repo, an unknown cwd, an unparsed call or a
 * path in no repo below it falls back to env.root with its live worktrees. Started in a folder that is in no repo, a cwd
 * in no repo adds nothing, and a write target in no repo or an unknown cwd is refused: no checkpoint could hold it.
 */
export function runRoots(env: Env, commands: SimpleCommand[] | undefined): RunRoots {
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
		if (c.cwd === null) return umbrella ? unknown : whole();
		for (const [p, writes] of [[c.cwd, false], ...writeTargets(c, env).map((t) => [t, true] as const)] as const) {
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
