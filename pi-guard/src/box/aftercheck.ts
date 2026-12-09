/**
 * The check after a boxed run (in place): Seatbelt matches a folder rename by the folder's name only, so a run can move
 * a folder out of a root, change a protected file in it, and move it back. Each root is compared with the run's baseline
 * checkpoint, and any protected file that changed is put back. Protected files checkpoints do not hold are kept
 * before the run (keepUnstored) and compared by stamp. Folders the run made unreadable are opened again first, so
 * nothing it changed hides from the check.
 */
import fs from "node:fs";
import path from "node:path";
import { type CheckpointStore, hashRoot, type SnapResult } from "../checkpoint/store.ts";
import { protectedPathspecs, protectedRel } from "../code-bearing.ts";
import type { BoxPolicy, Wall } from "./types.ts";

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));
/** Nested unreadable folders show up one level per try. */
const REOPEN_TRIES = 20;

/** Root to root-relative path to stamp: the protected files the checkpoints do not hold, as they were before the run. */
export type Kept = Map<string, Map<string, string>>;

const lstat = (p: string) => fs.lstatSync(p, { throwIfNoEntry: false });
/** Changes when the file's content, mode or identity does (a write or a chmod sets ctime). "?" when it cannot be read. */
const stamp = (p: string) => {
	try {
		const s = lstat(p);
		return s && !s.isDirectory() ? `${s.ino}:${s.size}:${s.mode}:${s.ctimeMs}` : undefined;
	} catch {
		return "?";
	}
};
const keptAt = (dir: string, root: string, rel: string) => path.join(dir, hashRoot(root), rel);

/** Gives the owner rwx back on a real dir (not a link) the run locked. */
function openDir(p: string): boolean {
	const s = lstat(p);
	if (!s?.isDirectory()) return false;
	if ((s.mode & 0o700) !== 0o700) fs.chmodSync(p, (s.mode & 0o7777) | 0o700);
	return true;
}

/** Opens every real dir from root down to abs, inside root only. */
function reopen(root: string, abs: string): void {
	const rel = path.relative(root, abs);
	if (rel.startsWith("..") || path.isAbsolute(rel)) return;
	let at = root;
	if (!openDir(at)) return;
	for (const part of rel ? rel.split("/") : []) {
		at = path.join(at, part);
		if (!openDir(at)) return;
	}
}

/** Removes p whole, opening dirs the run locked on the way. */
function remove(p: string): void {
	try {
		fs.rmSync(p, { recursive: true, force: true });
	} catch {
		const open = (d: string) => {
			if (!openDir(d)) return;
			for (const n of fs.readdirSync(d)) open(path.join(d, n));
		};
		open(p);
		fs.rmSync(p, { recursive: true, force: true });
	}
}

/** Copies a file or symlink, cloning on APFS (no extra space), into a fresh path. */
function copy(from: string, to: string): void {
	fs.mkdirSync(path.dirname(to), { recursive: true, mode: 0o700 });
	remove(to);
	if (fs.lstatSync(from).isSymbolicLink()) fs.symlinkSync(fs.readlinkSync(from), to);
	else fs.copyFileSync(from, to, fs.constants.COPYFILE_FICLONE);
}

/**
 * Makes every folder from root down to dirRel a real, open dir, removing a link or file the run left in the way, so a
 * restore cannot write through a link out of the root. A kept file never sat under a link: git does not list files behind one.
 */
function realDirs(root: string, dirRel: string): void {
	openDir(root);
	let at = root;
	for (const part of dirRel === "." ? [] : dirRel.split("/")) {
		at = path.join(at, part);
		if (openDir(at)) continue;
		if (lstat(at)) remove(at);
		fs.mkdirSync(at, { mode: 0o755 });
	}
}

/** The protected files of root checkpoints do not hold, opening the folders git could not read. */
async function unstoredProtected(store: CheckpointStore, root: string): Promise<string[]> {
	for (let i = 0; ; i++) {
		const { files, unreadable } = await store.unstored(root, protectedPathspecs());
		if (!unreadable.length) return files.filter(protectedRel);
		if (i === REOPEN_TRIES) throw new Error(`folders stay unreadable: ${unreadable.join(", ")}`);
		for (const d of unreadable) reopen(root, d);
	}
}

/** A snapshot of root that saw every folder: the ones git could not open are opened and the snapshot taken again. */
async function snapshotOpen(store: CheckpointStore, root: string, label: string): Promise<SnapResult> {
	for (let i = 0; ; i++) {
		const snap = await store.snapshot([root], label);
		if (!snap.ok || !snap.unreadable.length) return snap;
		if (i === REOPEN_TRIES) throw new Error(`folders stay unreadable: ${snap.unreadable.join(", ")}`);
		for (const d of snap.unreadable) reopen(root, d);
	}
}

/**
 * Before a run: every protected file of the roots that checkpoints do not hold (git-ignored, over the size cap) is
 * stamped and copied under dir, so the check after the run can see and undo a change to it.
 */
export async function keepUnstored(store: CheckpointStore, roots: string[], dir: string): Promise<Kept> {
	const kept: Kept = new Map();
	for (const root of roots) {
		const files = new Map<string, string>();
		for (const rel of await unstoredProtected(store, root)) {
			const abs = path.join(root, rel);
			const s = stamp(abs);
			if (s === undefined || s === "?") continue;
			copy(abs, keptAt(dir, root, rel));
			files.set(rel, s);
		}
		kept.set(root, files);
	}
	return kept;
}

/**
 * The kept files of root that changed or went missing are restored from their copies: no checkpoint holds them. Then a
 * protected file checkpoints do not hold that appeared is moved to dir.planted. Each file on its own: one that fails
 * becomes a wall and the rest go on.
 */
async function checkUnstored(store: CheckpointStore, root: string, before: Map<string, string>, dir: string, allowExact: string[]): Promise<Wall[]> {
	const walls: Wall[] = [];
	const wall = (abs: string, how: string) => walls.push({ kind: "other", text: `changed a protected file by moving its folder: ${abs} (${how})` });
	for (const [rel, was] of before) {
		const abs = path.join(root, rel);
		if (allowExact.includes(abs)) continue;
		try {
			if (stamp(abs) === was) continue;
			realDirs(root, path.dirname(rel));
			copy(keptAt(dir, root, rel), abs);
			wall(abs, "undone");
		} catch (e) {
			wall(abs, `could not undo: ${message(e)}; its copy is ${keptAt(dir, root, rel)}`);
		}
	}
	let now: string[];
	try {
		now = await unstoredProtected(store, root);
	} catch (e) {
		walls.push({ kind: "other", text: `could not list the protected files checkpoints skip in ${root} after the run (${message(e)})` });
		return walls;
	}
	for (const rel of now) {
		const abs = path.join(root, rel);
		if (before.has(rel) || allowExact.includes(abs) || stamp(abs) === undefined) continue;
		const aside = keptAt(`${dir}.planted`, root, rel);
		try {
			try {
				copy(abs, aside);
			} catch (e) {
				// chmod follows links: only a plain file the run locked gets its read bit back.
				if (!lstat(abs)?.isFile()) throw e;
				fs.chmodSync(abs, 0o600);
				copy(abs, aside);
			}
			remove(abs);
			wall(abs, `moved to ${aside}`);
		} catch (e) {
			try {
				remove(abs);
				wall(abs, `removed; no copy kept: ${message(e)}`);
			} catch (e2) {
				wall(abs, `could not remove: ${message(e2)}`);
			}
		}
	}
	return walls;
}

/**
 * Restores every protected file of the run's roots that differs from the baseline: changed or deleted ones from the
 * checkpoint, added ones removed. Paths granted exactly (allowExact) stay. When a root cannot be checked, the whole
 * root goes back to the baseline. One "other" wall per path or failed root.
 */
export async function checkProtected(
	store: CheckpointStore,
	run: { policy: BoxPolicy; baseline: Map<string, string>; original: string; kept?: Kept; keepDir?: string },
): Promise<Wall[]> {
	const walls: Wall[] = [];
	for (const root of run.policy.roots) {
		const baseline = run.baseline.get(root);
		if (!baseline) continue;
		// First, so the folders the run locked are open for the kept files too.
		let snap: SnapResult | Error;
		try {
			snap = await snapshotOpen(store, root, `after ${run.original.slice(0, 40)}`);
		} catch (e) {
			snap = e instanceof Error ? e : new Error(String(e));
		}
		const kept = run.kept?.get(root);
		if (kept && run.keepDir) {
			try {
				walls.push(...(await checkUnstored(store, root, kept, run.keepDir, run.policy.allowExact)));
			} catch (e) {
				walls.push({ kind: "other", text: `could not check the protected files checkpoints skip in ${root} (${message(e)})` });
			}
		}
		try {
			if (snap instanceof Error) throw snap;
			if (!snap.ok) throw new Error(snap.why);
			const now = snap.checkpoints.find((c) => c.root === root)?.id ?? (await store.list(root))[0]?.id;
			if (!now) throw new Error("no checkpoint");
			if (now === baseline) continue;
			const [before, after] = await Promise.all([store.filesAt(root, baseline), store.filesAt(root, now)]);
			for (const rel of new Set([...before.keys(), ...after.keys()])) {
				// A kept file was checked above; a .gitignore change can make it look added here.
				if (before.get(rel) === after.get(rel) || !protectedRel(rel) || kept?.has(rel)) continue;
				const abs = path.join(root, rel);
				if (run.policy.allowExact.includes(abs)) continue;
				try {
					if (before.has(rel)) await store.restore(root, baseline, abs);
					else if (lstat(abs)?.isDirectory() === false) remove(abs);
					walls.push({ kind: "other", text: `changed a protected file by moving its folder: ${abs} (undone)` });
				} catch (e) {
					walls.push({ kind: "other", text: `changed a protected file by moving its folder: ${abs} (could not undo: ${message(e)}; run /guard rollback)` });
				}
			}
		} catch (e) {
			const why = message(e);
			let undone = true;
			try {
				await store.restore(root, baseline);
			} catch {
				undone = false;
			}
			walls.push({ kind: "other", text: `could not check protected files after the run (${why}); ${undone ? `the run's changes in ${root} were undone` : `${root} could not be restored: run /guard rollback`}` });
		}
	}
	return walls;
}
