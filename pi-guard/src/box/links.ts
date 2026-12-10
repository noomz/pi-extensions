/**
 * Spec 2026-12-10 §7, reviews 7 and 8: a boxed run may make symlinks (builds do), and one inside a root that leads to a
 * place the box can write outside the roots (/tmp, the temp dir, the scratch volume) would let unboxed tools read files
 * with protected names that no rule saw. After each run these links are found and removed. Folders the run locked are
 * opened first: a run is refused before it starts when a root holds a folder it cannot read, so the run locked them.
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { protectedRel } from "../code-bearing.ts";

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
	const { links, unreadable } = walkRoots(roots, places);
	return { links, unreadable };
}

/**
 * A link outside node_modules to a folder inside one: npm workspaces read it as a package, so it makes a dependency's
 * package.json a protected file in the root (review 14). Stamped like a protected path, so a new one is moved aside.
 */
function packageLink(rel: string, p: string, e: fs.Dirent): boolean {
	if (!e.isSymbolicLink() || rel.split("/").includes("node_modules")) return false;
	try {
		const target = fs.realpathSync.native(p);
		return target.split("/").includes("node_modules") && fs.statSync(target).isDirectory();
	} catch {
		return false;
	}
}

/** A protected path on disk: root-relative, and the inode it is. */
export type Stamp = [rel: string, ino: number];

/**
 * One walk of the roots: scratchLinks' links and unreadable dirs, and each root's protected paths (protectedRel) with
 * their inodes. A protected dir is listed, not entered: the box cannot write inside one, so its files change only when
 * the dir itself is replaced, which changes its inode.
 */
export function walkRoots(roots: string[], places: string[], opts: { unlock?: boolean } = {}): { links: string[]; unreadable: string[]; protectedPaths: Map<string, Stamp[]> } {
	// After a run every lock is the run's, so the walk undoes it. Before one, a locked folder is the user's: never opened.
	const open = opts.unlock ?? true;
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
	const protectedPaths = new Map<string, Stamp[]>();
	for (const root of roots) {
		const prot: Stamp[] = [];
		protectedPaths.set(root, prot);
		const stack = [root];
		while (stack.length) {
			const dir = stack.pop() as string;
			let entries: fs.Dirent[];
			try {
				entries = fs.readdirSync(dir, { withFileTypes: true });
			} catch {
				if (!open || !reopen(dir)) {
					unreadable.push(dir);
					continue;
				}
				entries = fs.readdirSync(dir, { withFileTypes: true });
			}
			// A dir that lists but cannot be searched (mode 444, a deny-search ACL) fails on its entries, not on readdir.
			const visit = () => {
				const found: { p: string; e: fs.Dirent; ino: number }[] = [];
				for (const e of entries) {
					const p = path.join(dir, e.name);
					found.push({ p, e, ino: fs.lstatSync(p).ino });
				}
				return found;
			};
			let found: ReturnType<typeof visit>;
			try {
				found = visit();
			} catch {
				try {
					if (!open) throw new Error("locked");
					unlock(dir);
					found = visit();
				} catch {
					unreadable.push(dir);
					continue;
				}
			}
			for (const { p, e, ino } of found) {
				const rel = path.relative(root, p);
				const isProt = protectedRel(rel) || packageLink(rel, p, e);
				if (isProt) prot.push([rel, ino]);
				if (e.isSymbolicLink()) {
					if (leadsInto(p)) links.push(p);
				} else if (e.isDirectory() && !isProt) stack.push(p);
			}
		}
	}
	return { links, unreadable, protectedPaths };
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
	/** Protected paths on disk in each root before the run; one that is there after and was not, or is another file now, is moved aside. */
	before?: { root: string; rels: Stamp[] }[];
}

/** Restores the gone ones of rels in root from checkpoint id; returns what it restored and what it could not. */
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

/** Moves p to dest, across volumes too, never through a link: p itself is moved, whatever it is. */
function moveAside(p: string, dest: string): void {
	fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o700 });
	try {
		fs.renameSync(p, dest);
	} catch (e) {
		if ((e as NodeJS.ErrnoException).code !== "EXDEV") throw e;
		fs.cpSync(p, dest, { recursive: true, verbatimSymlinks: true });
		fs.rmSync(p, { recursive: true, force: true });
	}
}

/**
 * Settles the roots after a run (spec 2026-12-10 §7, §9): removes links into the places the box writes outside them,
 * moves aside protected paths that were not there before the run (to aside, which the box cannot read), and restores
 * protected files the baseline held and the roots lost. Returns what it did as wall texts, and the roots it could not
 * settle: a folder it could not read, a link it could not remove, a path it could not move or restore.
 */
export async function settle(w: Walk, opts: { restore: Restore; aside: string }): Promise<{ walls: string[]; stuckRoots: string[] }> {
	const r = walkRoots(w.roots, w.places);
	const walls: string[] = [];
	const stuck: string[] = [...r.unreadable];
	for (const f of removeLinks(r.links)) stuck.push(f.link);
	for (const l of r.links) {
		const f = stuck.includes(l);
		walls.push(f ? `linked ${l} outside the project, and it could not be removed` : `linked ${l} outside the project (removed)`);
	}
	for (const d of r.unreadable) walls.push(`could not check ${d} for links and protected files`);
	for (const b of w.before ?? []) {
		// Names as APFS matches them, case-folded and NFC: a case-only rename is the same file under the same name.
		const key = (rel: string) => rel.normalize("NFC").toLowerCase();
		const before = new Map(b.rels.map(([rel, ino]) => [key(rel), ino]));
		const moved: string[] = [];
		const changed = (r.protectedPaths.get(b.root) ?? []).filter(([rel, ino]) => before.get(key(rel)) !== ino).map(([rel]) => rel);
		for (const rel of changed.sort()) {
			if (moved.some((m) => rel.startsWith(`${m}/`))) continue;
			const p = path.join(b.root, rel);
			const dest = path.join(opts.aside, b.root.replace(/[/\\]/g, "_"), rel);
			try {
				moveAside(p, dest);
				moved.push(rel);
				walls.push(`put ${p} in the project, which was not there before the run (moved to ${dest})`);
			} catch (e) {
				stuck.push(p);
				walls.push(`put ${p} in the project, and it could not be moved aside: ${e instanceof Error ? e.message : String(e)}`);
			}
		}
	}
	for (const x of w.restore ?? []) {
		const res = await opts.restore(x.root, x.id, x.rels).catch((e) => ({ restored: [] as string[], failed: [{ rel: ".", why: String(e) }] }));
		for (const rel of res.restored) walls.push(`took ${path.join(x.root, rel)} out of the project (restored)`);
		for (const f of res.failed) {
			stuck.push(path.join(x.root, f.rel));
			walls.push(`took ${path.join(x.root, f.rel)} out of the project, and it could not be restored: ${f.why}`);
		}
	}
	return { walls, stuckRoots: w.roots.filter((root) => stuck.some((p) => p === root || p.startsWith(`${root}/`))) };
}

/** settle(), failing closed: if it throws, every root of the walk is stuck and the walk's record stays. */
export async function settleOrStuck(w: Walk, opts: { restore: Restore; aside: string }): Promise<{ walls: string[]; stuckRoots: string[] }> {
	try {
		return await settle(w, opts);
	} catch (e) {
		return { walls: [`could not check the project after the run: ${e instanceof Error ? e.message : String(e)}`], stuckRoots: [...w.roots] };
	}
}

/** Ends a recorded walk: the record goes once its walk left nothing behind; otherwise it stays, and its roots stay refused. */
export function closeWalk(file: string, stuckRoots: string[]): void {
	if (!stuckRoots.length) fs.rmSync(file, { force: true });
}

/** Session start: settles every walk a dead session left. The roots of one that cannot settle stay refused, session after session. */
export async function finishPendingWalks(boxDir: string, restore: Restore): Promise<{ walls: string[]; stuckRoots: string[] }> {
	let names: string[] = [];
	try {
		names = fs.readdirSync(boxDir).filter((n) => n.endsWith(WALK));
	} catch {}
	const walls: string[] = [];
	const stuckRoots: string[] = [];
	for (const n of names) {
		const file = path.join(boxDir, n);
		let w: Walk;
		try {
			w = JSON.parse(fs.readFileSync(file, "utf8")) as Walk;
		} catch {
			continue;
		}
		const r = await settleOrStuck(w, { restore, aside: path.join(boxDir, `${n.slice(0, -WALK.length)}.planted`) });
		walls.push(...r.walls);
		stuckRoots.push(...r.stuckRoots);
		closeWalk(file, r.stuckRoots);
	}
	return { walls, stuckRoots: [...new Set(stuckRoots)] };
}
