/**
 * The check after a boxed run (in place): Seatbelt matches a folder rename by the folder's name only, so a run can move
 * a folder out of a root, change a protected file in it, and move it back. Each root is compared with the run's baseline
 * checkpoint, and any protected file that changed is put back. Protected files checkpoints do not hold are kept
 * before the run (keepUnstored) and compared by stamp.
 */
import fs from "node:fs";
import path from "node:path";
import { type CheckpointStore, hashRoot } from "../checkpoint/store.ts";
import { protectedPathspecs, protectedRel } from "../code-bearing.ts";
import type { BoxPolicy, Wall } from "./types.ts";

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Root to root-relative path to stamp: the protected files the checkpoints do not hold, as they were before the run. */
export type Kept = Map<string, Map<string, string>>;

/** Changes when the file's content, mode or identity does: a write or a chmod sets ctime, and only utimes-free ones keep it. */
const stamp = (p: string) => {
	const s = fs.lstatSync(p, { throwIfNoEntry: false });
	return s && !s.isDirectory() ? `${s.ino}:${s.size}:${s.mode}:${s.ctimeMs}` : undefined;
};
const keptAt = (dir: string, root: string, rel: string) => path.join(dir, hashRoot(root), rel);
const unstoredProtected = async (store: CheckpointStore, root: string) => (await store.unstored(root, protectedPathspecs())).filter(protectedRel);

/** Copies a file or symlink, cloning on APFS (no extra space), into a fresh path. */
function copy(from: string, to: string): void {
	fs.mkdirSync(path.dirname(to), { recursive: true, mode: 0o700 });
	fs.rmSync(to, { recursive: true, force: true });
	if (fs.lstatSync(from).isSymbolicLink()) fs.symlinkSync(fs.readlinkSync(from), to);
	else fs.copyFileSync(from, to, fs.constants.COPYFILE_FICLONE);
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
			if (s === undefined) continue;
			copy(abs, keptAt(dir, root, rel));
			files.set(rel, s);
		}
		kept.set(root, files);
	}
	return kept;
}

/** The kept files of root that changed, went missing or appeared: restored from the copy, or a new one moved aside to dir.planted. */
async function checkUnstored(store: CheckpointStore, root: string, before: Map<string, string>, dir: string, allowExact: string[]): Promise<Wall[]> {
	const walls: Wall[] = [];
	const now = new Set(await unstoredProtected(store, root));
	for (const rel of new Set([...before.keys(), ...now])) {
		const abs = path.join(root, rel);
		if (allowExact.includes(abs)) continue;
		const was = before.get(rel);
		if (was !== undefined) {
			if (stamp(abs) === was) continue;
			copy(keptAt(dir, root, rel), abs);
			walls.push({ kind: "other", text: `changed a protected file by moving its folder: ${abs} (undone)` });
		} else if (stamp(abs) !== undefined) {
			const aside = keptAt(`${dir}.planted`, root, rel);
			copy(abs, aside);
			fs.rmSync(abs, { force: true });
			walls.push({ kind: "other", text: `changed a protected file by moving its folder: ${abs} (moved to ${aside})` });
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
		try {
			const snap = await store.snapshot([root], `after ${run.original.slice(0, 40)}`);
			if (!snap.ok) throw new Error(snap.why);
			const now = snap.checkpoints.find((c) => c.root === root)?.id ?? (await store.list(root))[0]?.id;
			if (!now) throw new Error("no checkpoint");
			const kept = run.kept?.get(root);
			if (kept && run.keepDir) walls.push(...(await checkUnstored(store, root, kept, run.keepDir, run.policy.allowExact)));
			if (now === baseline) continue;
			const [before, after] = await Promise.all([store.filesAt(root, baseline), store.filesAt(root, now)]);
			for (const rel of new Set([...before.keys(), ...after.keys()])) {
				if (before.get(rel) === after.get(rel) || !protectedRel(rel)) continue;
				const abs = path.join(root, rel);
				if (run.policy.allowExact.includes(abs)) continue;
				if (before.has(rel)) await store.restore(root, baseline, abs);
				else if (fs.lstatSync(abs, { throwIfNoEntry: false })?.isDirectory() === false) fs.rmSync(abs);
				walls.push({ kind: "other", text: `changed a protected file by moving its folder: ${abs} (undone)` });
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
