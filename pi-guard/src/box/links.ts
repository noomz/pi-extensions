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
 * A link outside node_modules that makes a folder from elsewhere appear in the root: one leading to a folder outside the
 * root (another repo, a package cache), dangling outside it, or leading into a node_modules folder (npm workspaces read
 * it as a package). Its files would be protected paths no stamp saw (reviews 14, 15), so the link itself is stamped like
 * one and a new one is moved aside.
 */
function outLink(root: string, rel: string, p: string, e: fs.Dirent): boolean {
	if (!e.isSymbolicLink() || rel.split("/").includes("node_modules")) return false;
	const inRoot = (t: string) => t === root || t.startsWith(`${root}/`);
	try {
		const target = fs.realpathSync.native(p);
		if (!fs.statSync(target).isDirectory()) return false;
		return !inRoot(target) || target.split("/").includes("node_modules");
	} catch {
		// Dangling: where it would lead once something makes the target.
		let cur = p;
		for (let i = 0; i < MAX_HOPS; i++) {
			let t: string;
			try {
				t = fs.readlinkSync(cur);
			} catch {
				break;
			}
			cur = path.isAbsolute(t) ? t : `${path.dirname(cur)}/${t}`;
		}
		return !inRoot(realish(cur));
	}
}

/**
 * A protected path on disk: root-relative, and what it is. A file: inode, size and change time. The box cannot set a
 * change time, so an edit made while the file's folder was away still shows (review 18); renaming the folder above it
 * leaves it as is (probed on APFS). A dir: its inode alone, since its files have their own stamps.
 */
export type Stamp = [rel: string, sig: string];

const sigOf = (st: fs.Stats) => (st.isDirectory() ? `${st.ino}` : `${st.ino}:${st.size}:${st.ctimeMs}`);

/**
 * One walk of the roots: scratchLinks' links and unreadable dirs, and each root's protected paths (protectedRel) with
 * their inodes. A settings dir is entered too, so a git-ignored file in it (.claude/settings.local.json) has its own
 * stamp (review 17). A nested .git is stamped as one: a root holding a nested repo is never boxed.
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
				const found: { p: string; e: fs.Dirent; sig: string }[] = [];
				for (const e of entries) {
					const p = path.join(dir, e.name);
					found.push({ p, e, sig: sigOf(fs.lstatSync(p)) });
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
			for (const { p, e, sig } of found) {
				const rel = path.relative(root, p);
				const isProt = protectedRel(rel) || outLink(root, rel, p, e);
				if (isProt) prot.push([rel, sig]);
				if (e.isSymbolicLink()) {
					if (leadsInto(p)) links.push(p);
				} else if (e.isDirectory() && (!isProt || e.name.toLowerCase() !== ".git")) stack.push(p);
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
	/** The run's exact grants (BoxPolicy.allowExact): a granted path may change. Paths inside a granted dir are still checked. */
	allowExact?: string[];
	/** T24 (D6, D9): the pi that owns the run, by pid and kernel start time; a later session leaves the walk to a live owner. */
	owner?: { pid: number; start: string };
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

/** Moves p to dest, across volumes too, never through a link: p itself is moved, whatever it is. Unlocks p and its folder first if the run locked them. */
function moveAside(p: string, dest: string): void {
	fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o700 });
	try {
		fs.renameSync(p, dest);
	} catch {
		unlock(path.dirname(p));
		unlock(p);
		moveAcross(p, dest);
	}
}

function moveAcross(p: string, dest: string): void {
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
	// Names as APFS matches them, case-folded and NFC: a case-only rename is the same file under the same name.
	const key = (rel: string) => rel.normalize("NFC").toLowerCase();
	const gone: { root: string; rel: string }[] = [];
	// One stage numbering for the whole call: two roots of one run must never share a stage path.
	let stageN = 0;
	for (const b of w.before ?? []) {
		const before = new Map(b.rels.map(([rel, sig]) => [key(rel), sig]));
		const now = r.protectedPaths.get(b.root) ?? [];
		const nowSig = new Map(now.map(([rel, sig]) => [key(rel), sig]));
		// Stamped before and not the same file now: moved, swapped, edited or removed. By stamp, to find a moved one.
		const granted = new Set((w.allowExact ?? []).map((g) => key(g)));
		const free = (rel: string) => granted.has(key(path.join(b.root, rel)));
		const missing = new Map(b.rels.filter(([rel, sig]) => !free(rel) && nowSig.get(key(rel)) !== sig).map(([rel, sig]) => [sig, rel]));
		const changed = now.filter(([rel, sig]) => !free(rel) && before.get(key(rel)) !== sig).sort(([a], [b]) => (a < b ? -1 : 1));
		const asideOf = (rel: string) => path.join(opts.aside, b.root.replace(/[/\\]/g, "_"), rel);
		const moved: string[] = [];
		// Phase 1: every changed path leaves the root. One that is a file the root had before under another name (the run
		// moved or swapped it) waits in a stage dir; the rest go aside. Any path a staged file belongs at is then free.
		const staged: { from: string; home: string; at: string }[] = [];
		for (const [rel, sig] of changed) {
			if (moved.some((m) => rel.startsWith(`${m}/`))) continue;
			const p = path.join(b.root, rel);
			// A link removeLinks already took out above.
			if (!fs.lstatSync(p, { throwIfNoEntry: false })) continue;
			const home = missing.get(sig);
			const dest = home === undefined ? asideOf(rel) : path.join(opts.aside, "stage", String(stageN++), path.basename(rel));
			try {
				moveAside(p, dest);
				moved.push(rel);
				if (home === undefined) walls.push(`put ${p} in the project, which was not there before the run (moved to ${dest})`);
				else staged.push({ from: p, home, at: dest });
			} catch (e) {
				stuck.push(p);
				walls.push(`put ${p} in the project, and it could not be moved aside: ${e instanceof Error ? e.message : String(e)}`);
			}
		}
		// Phase 2: each staged file goes back where it was, unless a link now stands on the way.
		for (const s of staged) {
			const home = path.join(b.root, s.home);
			if (!linkOnPath(b.root, s.home) && !fs.lstatSync(home, { throwIfNoEntry: false })) {
				try {
					moveAside(s.at, home);
					for (const [sig, rel] of missing) if (rel === s.home) missing.delete(sig);
					walls.push(`moved ${home} to ${s.from} (moved back)`);
					continue;
				} catch {}
			}
			stuck.push(home);
			walls.push(`moved ${home} to ${s.from}, and it could not go back (kept at ${s.at})`);
		}
		for (const rel of missing.values()) gone.push({ root: b.root, rel });
	}
	for (const x of w.restore ?? []) {
		const res = await opts.restore(x.root, x.id, x.rels).catch((e) => ({ restored: [] as string[], failed: [{ rel: ".", why: String(e) }] }));
		for (const rel of res.restored) walls.push(`took ${path.join(x.root, rel)} out of the project (restored)`);
		for (const f of res.failed) {
			stuck.push(path.join(x.root, f.rel));
			walls.push(`took ${path.join(x.root, f.rel)} out of the project, and it could not be restored: ${f.why}`);
		}
	}
	// Gone after the restore too: a protected file no checkpoint held (git-ignored) that left the root. No copy was kept.
	for (const g of gone) {
		const p = path.join(g.root, g.rel);
		// A link on the way would show another file at p: the root's own file is still gone.
		if (fs.lstatSync(p, { throwIfNoEntry: false }) && !linkOnPath(g.root, g.rel)) continue;
		stuck.push(p);
		walls.push(`took ${p} out of the project, and no copy was kept to restore it`);
	}
	return { walls, stuckRoots: w.roots.filter((root) => stuck.some((p) => p === root || p.startsWith(`${root}/`))) };
}

/** A link stands on rel's path below root: moving a file back there would go through it. */
function linkOnPath(root: string, rel: string): boolean {
	let dir = root;
	for (const part of rel.split("/").slice(0, -1)) {
		dir = path.join(dir, part);
		if (fs.lstatSync(dir, { throwIfNoEntry: false })?.isSymbolicLink()) return true;
	}
	return false;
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
export async function finishPendingWalks(boxDir: string, restore: Restore, o: { skip?: (w: Walk) => boolean | Promise<boolean> } = {}): Promise<{ walls: string[]; stuckRoots: string[] }> {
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
		// T24 (D9): a walk whose owner still runs (or may: unknown) is that owner's; a job of it may still write.
		if (await o.skip?.(w)) continue;
		const r = await settleOrStuck(w, { restore, aside: path.join(boxDir, `${n.slice(0, -WALK.length)}.planted`) });
		walls.push(...r.walls);
		stuckRoots.push(...r.stuckRoots);
		closeWalk(file, r.stuckRoots);
	}
	return { walls, stuckRoots: [...new Set(stuckRoots)] };
}