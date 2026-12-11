/** /guard rollback: list checkpoints, show a diff, restore everything or one file. */
import type { Checkpoint, CheckpointStore } from "./store.ts";

export interface RollbackUi {
	hasUI: boolean;
	notify(message: string, level: "info" | "warning" | "error"): void;
	confirm(title: string, message: string): Promise<boolean>;
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

export function describeCheckpoint(n: number, c: Checkpoint): string {
	return `${n}. ${c.id.slice(0, 8)}  ${c.at.slice(0, 16).replace("T", " ")}  ${c.label}  (${plural(c.files, "file")}, +${c.added}/-${c.removed})`;
}

/**
 * `args` is what follows "rollback". Display numbers count across the roots in order and are
 * mapped to an id when the command runs, so a number from an older listing can point elsewhere.
 */
export async function runRollback(store: CheckpointStore, roots: string[], args: string, ui: RollbackUi): Promise<void> {
	const all: Checkpoint[] = [];
	for (const root of roots) all.push(...(await store.list(root)));
	const at = (token: string | undefined) => (token && /^\d+$/u.test(token) ? all[Number(token) - 1] : undefined);
	const [first, second, ...rest] = args.split(/\s+/u).filter(Boolean);

	if (!first) {
		if (!all.length) return ui.notify("pi-guard: no checkpoints yet. One is taken before each boxed run.", "info");
		const lines: string[] = [];
		let n = 0;
		for (const root of roots) {
			const mine = all.filter((c) => c.root === root);
			if (!mine.length) continue;
			if (roots.length > 1) lines.push(root);
			for (const c of mine) lines.push(describeCheckpoint(++n, c));
		}
		for (const root of roots) {
			const nested = await store.nested(root);
			if (nested.length) lines.push(`Nested git repos are not stored, so a rollback does not touch them: ${nested.join(", ")}`);
		}
		lines.push("/guard rollback diff <n> | /guard rollback <n> | /guard rollback <n> <file>");
		lines.push("Files that match the excludes (node_modules, .env, build output, logs, binaries, files over 10 MB) and the project's own .pi/pi-guard.json are not stored, so a rollback does not touch them.");
		return ui.notify(lines.join("\n"), "info");
	}

	const wantsDiff = first === "diff";
	const target = at(wantsDiff ? second : first);
	if (!target) return ui.notify(`pi-guard: no checkpoint ${(wantsDiff ? second : first) ?? ""}. /guard rollback lists them.`, "warning");
	try {
		if (wantsDiff) {
			const d = await store.diff(target.root, target.id);
			return ui.notify(d.trim() || "pi-guard: no difference from the files now.", "info");
		}
		const file = wantsDiff ? undefined : [second, ...rest].filter((s) => s !== undefined).join(" ") || undefined;
		const what = file ? `${file} from checkpoint ${first}` : `checkpoint ${first}`;
		if (ui.hasUI && !(await ui.confirm(`Restore ${what}?`, `${target.label} (${target.id.slice(0, 8)}) in ${target.root}. Files it holds are put back; files created since stay. A pre-rollback checkpoint is taken first, so this can be undone.`))) {
			return ui.notify("pi-guard: rollback cancelled.", "info");
		}
		const res = await store.restore(target.root, target.id, file);
		const names = res.restored.length ? `: ${res.restored.slice(0, 20).join(", ")}${res.restored.length > 20 ? `, and ${res.restored.length - 20} more` : ""}` : "";
		const done = !file
			? `restored ${plural(res.restored.length, "file")} from ${what}${names}`
			: res.restored.length
				? `restored ${res.restored.join(", ")} from checkpoint ${first}`
				: `${file} already matches checkpoint ${first}`;
		ui.notify(`pi-guard: ${done}. A pre-rollback checkpoint was taken; /guard rollback lists it.`, "info");
	} catch (err) {
		ui.notify(`pi-guard: rollback failed: ${err instanceof Error ? err.message : String(err)}`, "error");
	}
}
