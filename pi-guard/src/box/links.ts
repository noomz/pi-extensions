/**
 * Spec 2026-12-10 §7, reviews 7 and 8: a boxed run may make symlinks (builds do), and one inside a root that leads to a
 * place the box can write outside the roots (/tmp, the temp dir, the scratch volume) would let unboxed tools read files
 * with protected names that no rule saw. After each run these links are found and removed. Folders the run locked are
 * opened first: a run is refused before it starts when a root holds a folder it cannot read, so the run locked them.
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

/** Hops followed in a chain of links, as the kernel's own limit (MAXSYMLINKS). */
const MAX_HOPS = 32;

/** The kernel's resolution of p's deepest existing ancestor, joined with the rest: ".." after a link resolves past the link. */
function realish(p: string): string {
	const rest: string[] = [];
	for (let a = p; ; a = path.dirname(a)) {
		try {
			return path.join(fs.realpathSync.native(a), ...rest.reverse());
		} catch {
			if (a === path.dirname(a)) return p;
			rest.push(path.basename(a));
		}
	}
}

/**
 * Undoes what a run as this user can do to lock p: the user immutable and append flags, ACLs, and the owner's rwx bits
 * (for a dir). System flags need root, which the box does not have. A link is unlocked itself, never what it points at.
 */
export function unlock(p: string): void {
	const st = fs.lstatSync(p, { throwIfNoEntry: false });
	if (!st) return;
	const link = st.isSymbolicLink();
	spawnSync("/usr/bin/chflags", [...(link ? ["-h"] : []), "nouchg,nouappnd", p]);
	spawnSync("/bin/chmod", [...(link ? ["-h"] : []), "-N", p]);
	if (st.isDirectory()) fs.chmodSync(p, (st.mode & 0o7777) | 0o700);
}

/** A dir (not a link) the walk could not list: unlock it and say whether it can be listed now. */
function reopen(dir: string): boolean {
	try {
		if (!fs.lstatSync(dir).isDirectory()) return false;
		unlock(dir);
		fs.readdirSync(dir);
		return true;
	} catch {
		return false;
	}
}

/**
 * Symlinks under roots that lead into one of places (the writable dirs outside the roots), directly, relatively, through
 * other links or "..", or dangling; and dirs the walk could not read even after opening them.
 */
export function scratchLinks(roots: string[], places: string[]): { links: string[]; unreadable: string[] } {
	const spots = [...new Set(places.flatMap((p) => [p, realish(p)]))];
	const into = (p: string) => spots.some((m) => p === m || p.startsWith(`${m}/`));
	const leadsInto = (link: string) => {
		try {
			if (into(fs.realpathSync.native(link))) return true;
		} catch {}
		// Dangling or looping: follow the chain hop by hop, never folding ".." by text.
		let cur = link;
		for (let i = 0; i < MAX_HOPS; i++) {
			let target: string;
			try {
				target = fs.readlinkSync(cur);
			} catch {
				return false;
			}
			cur = path.isAbsolute(target) ? target : `${path.dirname(cur)}/${target}`;
			if (into(cur) || into(realish(cur))) return true;
		}
		// A chain this long is no build's: treat it as leading anywhere.
		return true;
	};
	const links: string[] = [];
	const unreadable: string[] = [];
	for (const root of roots) {
		const stack = [root];
		while (stack.length) {
			const dir = stack.pop() as string;
			let entries: fs.Dirent[];
			try {
				entries = fs.readdirSync(dir, { withFileTypes: true });
			} catch {
				if (!reopen(dir)) {
					unreadable.push(dir);
					continue;
				}
				entries = fs.readdirSync(dir, { withFileTypes: true });
			}
			for (const e of entries) {
				const p = path.join(dir, e.name);
				if (e.isSymbolicLink()) {
					if (leadsInto(p)) links.push(p);
				} else if (e.isDirectory()) stack.push(p);
			}
		}
	}
	return { links, unreadable };
}

/** Removes each link, unlocking it and its folder first when the run locked them. Returns the links it could not remove, with why. */
export function removeLinks(links: string[]): { link: string; why: string }[] {
	const failed: { link: string; why: string }[] = [];
	for (const l of links) {
		try {
			fs.unlinkSync(l);
		} catch {
			try {
				unlock(path.dirname(l));
				unlock(l);
				fs.unlinkSync(l);
			} catch (e) {
				failed.push({ link: l, why: e instanceof Error ? e.message : String(e) });
			}
		}
	}
	return failed;
}

export interface Walk {
	roots: string[];
	places: string[];
	/** Protected files each root's baseline held, to restore if gone (missing.ts); absent until the run's checkpoint. */
	restore?: { root: string; id: string; rels: string[] }[];
}

/** Restores the gone ones of rels in root from checkpoint id; returns the ones it could not. */
export type Restore = (root: string, id: string, rels: string[]) => Promise<{ restored: string[]; failed: { rel: string; why: string }[] }>;

const WALK = ".walk";

/** Records the walk a run needs before it starts, so a session that dies before the run ends leaves it to the next one. */
export function pendingWalk(boxDir: string, runId: string, w: Walk): string {
	fs.mkdirSync(boxDir, { recursive: true, mode: 0o700 });
	const file = path.join(boxDir, `${runId}${WALK}`);
	fs.writeFileSync(`${file}.tmp`, JSON.stringify(w), { mode: 0o600 });
	fs.renameSync(`${file}.tmp`, file);
	return file;
}

/** One walk: links found and removed, and whether anything was left (a folder it could not read, a link it could not remove). */
export function walk(w: Walk): { links: string[]; failed: { link: string; why: string }[]; unreadable: string[]; stuckRoots: string[] } {
	const { links, unreadable } = scratchLinks(w.roots, w.places);
	const failed = removeLinks(links);
	const stuck = [...unreadable, ...failed.map((f) => f.link)];
	return { links, failed, unreadable, stuckRoots: w.roots.filter((r) => stuck.some((p) => p === r || p.startsWith(`${r}/`))) };
}

/** Ends a recorded walk: the record goes once its walk left nothing behind; otherwise it stays, and its roots stay refused. */
export function closeWalk(file: string, stuckRoots: string[]): void {
	if (!stuckRoots.length) fs.rmSync(file, { force: true });
}

/** Session start: finishes every walk a dead session left. The roots of a walk that cannot finish stay refused, session after session. */
export async function finishPendingWalks(boxDir: string, restore: Restore): Promise<{ removed: string[]; restored: string[]; stuckRoots: string[] }> {
	let names: string[] = [];
	try {
		names = fs.readdirSync(boxDir).filter((n) => n.endsWith(WALK));
	} catch {}
	const removed: string[] = [];
	const restored: string[] = [];
	const stuckRoots: string[] = [];
	for (const n of names) {
		const file = path.join(boxDir, n);
		let w: Walk;
		try {
			w = JSON.parse(fs.readFileSync(file, "utf8")) as Walk;
		} catch {
			continue;
		}
		const r = walk(w);
		removed.push(...r.links.filter((l) => !r.failed.some((f) => f.link === l)));
		const stuck = [...r.stuckRoots];
		for (const x of w.restore ?? []) {
			const res = await restore(x.root, x.id, x.rels).catch((e) => ({ restored: [], failed: [{ rel: "", why: String(e) }] }));
			restored.push(...res.restored.map((rel) => path.join(x.root, rel)));
			if (res.failed.length) stuck.push(x.root);
		}
		stuckRoots.push(...stuck);
		closeWalk(file, [...new Set(stuck)]);
	}
	return { removed, restored, stuckRoots: [...new Set(stuckRoots)] };
}
