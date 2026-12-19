/**
 * Card-flood estimate for T22 P1.2 (plan Task 9 step 2a): over recorded pi sessions, the allowed bash calls that ran on
 * the host with no card and would now get a card on Seatbelt. Script only; nothing here gates a call.
 *
 * Per session (header cwd, its folders by sessionFolders), each logged bash call that ran on the host with no card (route
 * "auto"; in entries from before the route field: guard allow, outcome allow, no answer, stage neither box nor off):
 * - boxed: no outside reason (outsideReason), so P1.2 boxes it;
 * - preflight: boxed, and gitPreflight refuses it now: a card;
 * - wall: boxed, and a write target lies outside every session folder (all of them outside a repo): it walls, and the
 *   retry gets the aeb7e07 card;
 * - taint: not boxed, after the session's first boxed call, and cardedAfterBox: the "may run project code an earlier
 *   sandboxed run changed" card (each boxed run taints the session, also a read-only one).
 * gitPreflight reads the repos as they are today, not as they were. stdout holds totals only (the repo is public).
 *
 * Usage: bun bench/route-flood.ts <session.jsonl | dir>...
 */
import os from "node:os";
import fs from "node:fs";
import { sessionFolders } from "../src/boundary.ts";
import { cardedAfterBox, followsBox, hostOnly, outsideReason } from "../src/box/boxable.ts";
import { gitPreflight } from "../src/box/git-preflight.ts";
import type { Decision } from "../src/decide.ts";
import { prepare } from "../src/decide.ts";
import { type Env, onlySetsDir, physical, tagsOf, within, worktreesOf, writeTargets } from "../src/effects.ts";
import { LOG_TYPE, type LogEntry } from "../src/log.ts";
import { sessionFiles } from "./b28-replay.ts";

interface Entry { type?: string; cwd?: string; customType?: string; data?: unknown; message?: { role?: string; content?: unknown } }

async function session(file: string, home: string) {
	const entries: Entry[] = fs.readFileSync(file, "utf8").split("\n").filter(Boolean).flatMap((l) => {
		try {
			return [JSON.parse(l) as Entry];
		} catch {
			return [];
		}
	});
	const cwd = entries.find((e) => e.type === "session")?.cwd ?? home;
	const n = { host: 0, boxed: 0, preflight: 0, wall: 0, taint: 0 };
	if (!fs.existsSync(cwd)) return n;
	const env: Env = { root: cwd, home, cdpath: false, worktrees: worktreesOf(cwd) };
	const folders = sessionFolders(env).map((f) => physical(f) ?? f);
	const commands = new Map<string, string>();
	for (const e of entries) {
		const m = e.type === "message" ? e.message : undefined;
		if (m?.role === "assistant" && Array.isArray(m.content))
			for (const b of m.content as { type?: string; id?: string; name?: string; arguments?: Record<string, unknown> }[])
				if (b?.type === "toolCall" && b.id && b.name === "bash" && typeof b.arguments?.command === "string") commands.set(b.id, b.arguments.command);
	}
	let tainted = false;
	for (const e of entries) {
		if (e.type !== "custom" || e.customType !== LOG_TYPE) continue;
		const log = e.data as Partial<LogEntry>;
		if (log?.v !== 1 || log.tool !== "bash" || !log.toolCallId) continue;
		if (log.stage === "box") tainted = true;
		const command = commands.get(log.toolCallId);
		const auto = log.route === "auto" || (log.route === undefined && log.guard === "allow" && log.outcome === "allow" && log.user === undefined && log.stage !== "box" && log.stage !== "off");
		if (!auto || command === undefined) continue;
		n.host++;
		try {
			const prep = prepare({ tool: "bash", input: { command } }, { env, cwd });
			const d = { decision: "allow", stage: log.stage ?? "rule", reason: "", parsed: prep.parsed, subjects: prep.subjects, envelope: true } as Decision;
			if (outsideReason(d, prep, env, cwd) !== undefined) {
				// planBox's legacy body: a changed-project-code card, or a host-only program that would follow the box (Gemini review of P1.2, finding 14).
				if (tainted && (cardedAfterBox(d, prep, env) || (hostOnly(prep) !== undefined && followsBox(d, prep, env)))) n.taint++;
				continue;
			}
			n.boxed++;
			tainted = true;
			const cmds = prep.parsed?.commands ?? [];
			const readOnly = !!prep.parsed?.ok && cmds.length > 0 && cmds.every((c) => !c.dynamic && (onlySetsDir(c) || tagsOf(c, env).has("readonly")));
			if (!(await gitPreflight(cmds, env, { inflight: 0 })).ok) n.preflight++;
			else if (!readOnly && cmds.some((c) => writeTargets(c, env).some((t) => t === null || !folders.some((f) => within(physical(t) ?? t, f))))) n.wall++;
		} catch {
			/* a call that cannot be read again is not counted */
		}
	}
	return n;
}

const files = sessionFiles(process.argv.slice(2));
if (!files.length) {
	console.error("usage: bun bench/route-flood.ts <session.jsonl | dir>...");
	process.exit(2);
}
const total = { sessions: 0, host: 0, boxed: 0, preflight: 0, wall: 0, taint: 0 };
for (const f of files) {
	const n = await session(f, os.homedir());
	if (!n.host) continue;
	total.sessions++;
	for (const k of ["host", "boxed", "preflight", "wall", "taint"] as const) total[k] += n[k];
}
const cards = total.preflight + total.wall + total.taint;
console.log(`sessions with host calls ${total.sessions}, host calls ${total.host}, now boxed ${total.boxed}, new cards ${cards} (preflight ${total.preflight}, wall ${total.wall}, taint ${total.taint}), per session ${(cards / Math.max(1, total.sessions)).toFixed(2)}`);
