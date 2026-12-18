/**
 * Boundary replay (SPEC-decidable I.shadow, SPEC-boundary T21): how many cards the session-boundary redesign would have
 * shown in recorded pi sessions. Script only; nothing here gates a call.
 *
 * Per gated bash call, in file order: the logged boundary shadow when there is one (logEntries merges a boxed run's
 * observed one); else, for a boxed run, its kernel records (recorded, or for a run from before T21 its walls turned into
 * records by fromWalls); else the crossings predicted from the command text, read from the session's toolCall by
 * toolCallId (the log summary is clipped). Per gated edit or write call (Codex review 2, C16): its logged boundary, else
 * the crossings predicted from its path (fileCrossings), as the live shadow predicts them. Pass 1 counts cards per
 * session with cardsFor (I.keep). Pass 2 counts them again with standing set to every pass-1 key whose kind may be
 * standing (KEEP), as if the person had kept each one.
 *
 * Usage: bun bench/boundary-replay.ts [--folder <abs>]... [--out <dir>] <session.jsonl | dir>...
 * --folder sets the session folders; by default each session's header cwd when it is in a repo (sessionFolders). Home
 * (os.homedir()) is used only to read ~ in commands and to print paths. stdout holds aggregate lines only. --out writes
 * one TSV call table per session (<id>.tsv) and is refused (exit 2, nothing written) anywhere in the repository unless
 * under bench/results/private/ (symlinks resolved, other spellings of the checkout too): its rows hold summaries, host
 * names and paths, and the repo is public. Each table is written without following a link at its name (writePrivateFile).
 *
 * Known limit: a kernel network record carries no address, so an observed connect is the host "*:<port>". It counts as
 * one host per port: one session card per port, standing in pass 2. stderr says how many calls had one.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { type Confidence, type Crossing, cardsFor, crossingKey, fileCrossings, KEEP, observedCrossings, predictedCrossings, sessionFolders, unattributedSetuid } from "../src/boundary.ts";
import type { DenialRecord, Wall } from "../src/box/types.ts";
import { redact } from "../src/context.ts";
import { type Env, worktreesOf } from "../src/effects.ts";
import { type BoxResultEntry, LOG_TYPE, type LogEntry, logEntries } from "../src/log.ts";
import { parseCommand, resolveToolPath } from "../src/parse.ts";
import { sessionFiles } from "./b28-replay.ts";
import { privateOutRefused, writePrivateFile } from "./lib.ts";

interface Entry {
	type?: string;
	timestamp?: string;
	cwd?: string;
	customType?: string;
	data?: unknown;
	message?: { role?: string; content?: unknown; toolCallId?: string; isError?: boolean };
}

/** One gated bash, edit or write call and what it would cross. */
interface Call {
	time: string;
	log: LogEntry;
	confidence: Confidence;
	crossings: Crossing[];
	failed: boolean;
	/** Review F14: setuid records in the run's window no mark ties to it; never a crossing, counted apart. */
	unattributed: number;
}

interface Session {
	id: string;
	calls: Call[];
}

/**
 * A pre-T21 box-result's walls as kernel records of the run: a path wall is a write (a read wall a read), a network wall
 * a connect to an unknown address, an "other" wall that names its program an exec of it. All belong to the run.
 */
export function fromWalls(walls: readonly Wall[]): DenialRecord[] {
	const out: DenialRecord[] = [];
	for (const w of walls) {
		if (w.kind === "path") out.push({ op: w.op === "read" ? "file-read*" : "file-write*", target: w.path, process: "?", attributed: true });
		else if (w.kind === "network") out.push({ op: "network-outbound", target: "remote:?:?", process: "?", attributed: true });
		else if (w.by !== undefined) out.push({ op: "process-exec*", target: w.by, process: "?", attributed: true });
	}
	return out;
}

const textOf = (content: unknown): string =>
	Array.isArray(content) ? content.map((b) => (b && typeof b === "object" && typeof (b as { text?: unknown }).text === "string" ? (b as { text: string }).text : "")).join("") : typeof content === "string" ? content : "";

/** The research TSV names: the first two groups of the session uuid in the file name, else the file name. */
const sessionId = (file: string) => /_([0-9a-f]{8}-[0-9a-f]{4})/.exec(path.basename(file))?.[1] ?? path.basename(file, ".jsonl");

function readSession(file: string, home: string, folderArgs: readonly string[]): Session {
	const entries: Entry[] = fs.readFileSync(file, "utf8").split("\n").filter(Boolean).flatMap((l) => {
		try {
			return [JSON.parse(l) as Entry];
		} catch {
			return [];
		}
	});
	const cwd = entries.find((e) => e.type === "session")?.cwd ?? home;
	const env: Env = { root: cwd, home, cdpath: false, worktrees: worktreesOf(cwd) };
	const folders = folderArgs.length ? [...folderArgs] : sessionFolders(env);
	const commands = new Map<string, string>();
	/** Codex review 2, C16: an edit or write call's path argument, by toolCallId. */
	const filePaths = new Map<string, string>();
	const results = new Map<string, { failed: boolean }>();
	const boxResults = new Map<string, BoxResultEntry>();
	const times = new Map<string, string>();
	for (const e of entries) {
		const m = e.type === "message" ? e.message : undefined;
		if (m?.role === "assistant" && Array.isArray(m.content)) {
			for (const b of m.content as { type?: string; id?: string; name?: string; arguments?: Record<string, unknown> }[]) {
				if (b?.type === "toolCall" && b.id && b.name === "bash" && typeof b.arguments?.command === "string") commands.set(b.id, b.arguments.command);
				if (b?.type === "toolCall" && b.id && (b.name === "edit" || b.name === "write") && typeof b.arguments?.path === "string") filePaths.set(b.id, b.arguments.path);
			}
		}
		if (m?.role === "toolResult" && m.toolCallId) {
			const code = /Command exited with code (\d+)/.exec(textOf(m.content))?.[1];
			results.set(m.toolCallId, { failed: !!m.isError || (code !== undefined && code !== "0") });
		}
		if (e.type !== "custom" || e.customType !== LOG_TYPE || !e.data) continue;
		const d = e.data as Partial<LogEntry> & Partial<BoxResultEntry>;
		if (d.type === "box-result" && d.toolCallId) boxResults.set(d.toolCallId, d as BoxResultEntry);
		else if (d.v === 1 && d.toolCallId && !times.has(d.toolCallId)) times.set(d.toolCallId, e.timestamp ?? "");
	}
	const calls: Call[] = [];
	for (const log of logEntries(entries)) {
		if (log.tool !== "bash" && log.tool !== "edit" && log.tool !== "write") continue;
		const id = log.toolCallId;
		const command = id ? commands.get(id) : undefined;
		const failed = (id && results.get(id)?.failed) || false;
		const time = (id && times.get(id)) || "";
		const box = id ? boxResults.get(id) : undefined;
		if (log.tool !== "bash") {
			// Codex review 2, C16: as the live shadow predicts a file tool, from its path (a logged boundary when there is one).
			const p = id ? filePaths.get(id) : undefined;
			const crossings = log.boundary?.crossings ?? fileCrossings(p === undefined ? undefined : (resolveToolPath(p, cwd, home) ?? undefined), folders, env);
			calls.push({ time, log, confidence: log.boundary?.confidence ?? "predicted", crossings, failed, unattributed: 0 });
		} else if (log.boundary) calls.push({ time, log, confidence: log.boundary.confidence, crossings: log.boundary.crossings, failed, unattributed: log.boundary.unattributed ?? 0 });
		else if (box) {
			const programs = command === undefined ? [] : parseCommand(command, cwd, env).commands.map((c) => path.basename(c.program));
			calls.push({ time, log, confidence: "observed", crossings: observedCrossings(box.recorded ?? fromWalls(box.walls ?? []), programs, folders, env), failed, unattributed: unattributedSetuid(box.recorded ?? []) });
		} else {
			const parsed = command === undefined ? undefined : parseCommand(command, cwd, env);
			calls.push({ time, log, confidence: "predicted", crossings: predictedCrossings(parsed, folders, env), failed, unattributed: 0 });
		}
	}
	return { id: sessionId(file), calls };
}

/** Cards per call of one session, with the given standing keys. */
function pass(s: Session, standing: ReadonlySet<string>): number[] {
	let seen: Set<string> = new Set();
	return s.calls.map((c) => {
		const r = cardsFor(c.crossings, seen, standing, c.failed);
		seen = r.seen;
		return r.cards;
	});
}

function main(): number {
	const args = process.argv.slice(2);
	const folders: string[] = [];
	let out: string | undefined;
	const files: string[] = [];
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if ((a === "--folder" || a === "--out") && args[i + 1] === undefined) return usage();
		if (a === "--folder") folders.push(path.resolve(args[++i]));
		else if (a === "--out") out = args[++i];
		else if (a.startsWith("--")) return usage();
		else files.push(a);
	}
	if (!files.length) return usage();
	if (out !== undefined && privateOutRefused(out)) {
		console.error("--out: per-call tables go under bench/results/private/ or outside the repository, never elsewhere in it");
		return 2;
	}
	const home = os.homedir();
	const sessions = sessionFiles(files).map((f) => readSession(f, home, folders));
	const first = sessions.map((s) => pass(s, new Set()));
	const standing = new Set(sessions.flatMap((s) => s.calls.flatMap((c) => c.crossings.filter((x) => KEEP[x.kind].standing).map(crossingKey))));
	const second = sessions.map((s) => pass(s, standing));
	const sum = (xs: readonly number[]) => xs.reduce((a, b) => a + b, 0);
	const lines = sessions.map((s, i) => `${s.id} calls ${s.calls.length} pass1 ${sum(first[i])} pass2 ${sum(second[i])}`);
	lines.push(`all sessions ${sessions.length} pass1 ${sum(first.flat())} pass2 ${sum(second.flat())}`);
	if (out !== undefined) {
		fs.mkdirSync(out, { recursive: true });
		const tilde = (p: string) => (p === home || p.startsWith(`${home}/`) ? `~${p.slice(home.length)}` : p);
		const cell = (t: string) => redact(t).replace(/[\t\r\n]+/g, " ");
		sessions.forEach((s, i) => {
			const rows = s.calls.map((c, j) =>
				[s.id, c.time, c.log.tool, c.log.summary, c.log.route ?? c.log.stage, c.confidence, c.crossings.map((x) => tilde(crossingKey(x))).join(", "), first[i][j], second[i][j]].map((v) => cell(String(v))).join("\t"),
			);
			writePrivateFile(path.join(out, `${s.id}.tsv`), `${["session\ttime\ttool\tsummary\troute\tconfidence\tcrossings\tpass1\tpass2", ...rows].join("\n")}\n`);
		});
	}
	const anyPort = sessions.reduce((n, s) => n + s.calls.filter((c) => c.crossings.some((x) => x.kind === "host" && x.target.startsWith("*:"))).length, 0);
	const unattributed = sessions.reduce((n, s) => n + s.calls.reduce((m, c) => m + c.unattributed, 0), 0);
	if (unattributed) console.error(`${unattributed} setuid exec record(s) in boxed runs' windows carried no run mark: not counted as crossings (review F14)`);
	if (anyPort) console.error(`${anyPort} call(s) had an observed connect with no address (kernel records name only the port): each counts as host "*:<port>", one session card per port, standing in pass 2`);
	console.log(lines.join("\n"));
	return 0;
}

function usage(): number {
	console.error("usage: bun bench/boundary-replay.ts [--folder <abs>]... [--out <dir>] <session.jsonl | dir>...");
	return 2;
}

if (import.meta.main) process.exitCode = main();
