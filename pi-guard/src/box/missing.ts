/**
 * Spec 2026-12-10 §9 (review 9): a run may move a folder from a root into the system temp dir, which stays on the roots'
 * volume because Apple's toolchain writes there. That takes the protected files in it out of the root. The name rules
 * stop a protected file from changing in place, so presence is the whole check: each protected file the run's baseline
 * checkpoint holds and the root no longer has is restored from that checkpoint.
 */
import fs from "node:fs";
import path from "node:path";
import type { CheckpointStore } from "../checkpoint/store.ts";
import { protectedRel } from "../code-bearing.ts";
import { unlock } from "./links.ts";

/** The protected files checkpoint id holds for root, root-relative. */
export async function protectedPresent(store: CheckpointStore, root: string, id: string): Promise<string[]> {
	return [...(await store.filesAt(root, id)).keys()].filter((rel) => protectedRel(rel));
}

/**
 * Opens the dirs from root down to rel's folder that the run locked, and says why rel cannot be restored safely: a link
 * standing where one of its folders was (a restore would write through it). Missing folders are fine: git makes them.
 */
function clearPath(root: string, rel: string): string | undefined {
	const parts = rel.split("/").slice(0, -1);
	let dir = root;
	for (const part of [".", ...parts]) {
		if (part !== ".") dir = path.join(dir, part);
		let st = fs.lstatSync(dir, { throwIfNoEntry: false });
		if (st === undefined) {
			try {
				unlock(path.dirname(dir));
			} catch {}
			st = fs.lstatSync(dir, { throwIfNoEntry: false });
			if (st === undefined) return undefined;
		}
		if (st.isSymbolicLink()) return `a link stands where its folder was: ${dir}`;
		if (!st.isDirectory()) return `a file stands where its folder was: ${dir}`;
		if ((st.mode & 0o700) !== 0o700) unlock(dir);
	}
	return undefined;
}

/** Restores each of rels that root no longer has, from checkpoint id. Returns what it restored and what it could not, with why. */
export async function restoreMissing(store: CheckpointStore, root: string, id: string, rels: string[]): Promise<{ restored: string[]; failed: { rel: string; why: string }[] }> {
	const restored: string[] = [];
	const failed: { rel: string; why: string }[] = [];
	for (const rel of rels) {
		const blocked = clearPath(root, rel);
		const abs = path.join(root, rel);
		if (!blocked && fs.lstatSync(abs, { throwIfNoEntry: false })) continue;
		if (blocked) {
			failed.push({ rel, why: blocked });
			continue;
		}
		try {
			await store.restore(root, id, abs);
			restored.push(rel);
		} catch (e) {
			failed.push({ rel, why: e instanceof Error ? e.message : String(e) });
		}
	}
	return { restored, failed };
}
