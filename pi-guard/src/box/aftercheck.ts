/**
 * The check after a boxed run (in place): Seatbelt matches a folder rename by the folder's name only, so a run can move
 * a folder out of a root, change a protected file in it, and move it back. Each root is compared with the run's baseline
 * checkpoint, and any protected file that changed is put back.
 */
import fs from "node:fs";
import path from "node:path";
import type { CheckpointStore } from "../checkpoint/store.ts";
import { protectedRel } from "../code-bearing.ts";
import type { BoxPolicy, Wall } from "./types.ts";

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

/**
 * Restores every protected file of the run's roots that differs from the baseline: changed or deleted ones from the
 * checkpoint, added ones removed. Paths granted exactly (allowExact) stay. When a root cannot be checked, the whole
 * root goes back to the baseline. One "other" wall per path or failed root.
 */
export async function checkProtected(store: CheckpointStore, run: { policy: BoxPolicy; baseline: Map<string, string>; original: string }): Promise<Wall[]> {
	const walls: Wall[] = [];
	for (const root of run.policy.roots) {
		const baseline = run.baseline.get(root);
		if (!baseline) continue;
		try {
			const snap = await store.snapshot([root], `after ${run.original.slice(0, 40)}`);
			if (!snap.ok) throw new Error(snap.why);
			const now = snap.checkpoints.find((c) => c.root === root)?.id ?? (await store.list(root))[0]?.id;
			if (!now) throw new Error("no checkpoint");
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
