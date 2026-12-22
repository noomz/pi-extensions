/**
 * SPEC-boundary I.job (T24 P3.2, D10): the door job. A program that cannot run in the box is started, after a card every
 * time, under an allow-all profile that denies writes to the whole marker root except its own marker (review G1: so it
 * can neither delete the shared control nor remove its own marker), with its own control path, so a scan of its marker
 * finds it and a stop ends it. Pure verdict here (doorJobFromFacts, mirrored by Decide.DoorJobOf); the facts that need
 * the disk (programFacts: stat, sha256, codesign entitlements) are read apart and read again right before spawn (V40).
 * Refused before start: every plain-door refusal, a setuid or setgid program, a program that sandboxes itself
 * (sandbox-exec, the app-sandbox entitlement, or entitlements that cannot be read), tart run until the owner's probe
 * passes (TART_RUN_JOB), the process-list helper, a key refused this session (V33), jobs off, no person. Never a run: no
 * answer in scope exists for a door job (I.keep: once, never standing).
 */
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { crossingKey } from "../boundary.ts";
import { type DoorCall, type DoorCtx, type DoorFacts, doorFacts, doorFromFacts } from "./verdict.ts";

/** OQ10 (Task 9, owner-run): tart run stays refused as a door job until the owner's probe on mac_jr passes. */
// Owner 2026-12-22: on after bench/tart-job-probe.ts passed on mac_jr (the VM runs in tart, found by the scan, stopped with the job).
export const TART_RUN_JOB = true;
export const TART_RUN_WHY = "pi-guard: tart run cannot run as a job yet: its VM may start outside the job (owner probe pending); run it in your own terminal";

/** What a door job's program is on disk, bound at the card and compared right before spawn (V40). */
export interface ProgramFacts {
	real: string;
	dev: number;
	ino: number;
	size: number;
	mtimeMs: number;
	mode: number;
	sha256: string;
	/** com.apple.security.app-sandbox is true; "unknown": codesign gave an answer the rules below do not read (OQ16). */
	appSandbox: boolean | "unknown";
}

/** The facts doorJobFromFacts decides on, in its order, all booleans (Decide.DoorJobFacts). */
export interface DoorJobFacts {
	door: DoorFacts;
	/** The calling run is one of this session's calls in flight (the relay's member check passed, the run is live). */
	inFlight: boolean;
	setid: boolean;
	selfSandbox: boolean;
	tartRun: boolean;
	/** The person refused this door job this session (V33). */
	refusedJob: boolean;
	jobsReady: boolean;
	hasUI: boolean;
}
export const DOOR_JOB_FACTS = ["inFlight", "setid", "selfSandbox", "tartRun", "refusedJob", "jobsReady", "hasUI"] as const;
export type DoorJobVerdict = { kind: "refuse"; why: string } | { kind: "card"; key: string; program: string; argv: string[] };

/**
 * SPEC-boundary I.job, I.keep, V23 (T24 P3.2): the door job's verdict kind from its facts. tartOk is TART_RUN_JOB (a fact
 * for the model). Never "run".
 */
export function doorJobFromFacts(f: DoorJobFacts, tartOk: boolean = TART_RUN_JOB): "refuse" | "card" {
	if (!f.inFlight || !f.door.member) return "refuse";
	if (doorFromFacts(f.door) === "refuse") return "refuse";
	if (f.setid || f.selfSandbox || (f.tartRun && !tartOk)) return "refuse";
	if (!f.door.plain || f.refusedJob || !f.jobsReady || !f.hasUI) return "refuse";
	return "card";
}

/** Review G1 F6.3: tart's run, in any spelling: the folded name of the real path or argv0 is tart, and the first word that is not an option is run or a verb not known to only read. */
const TART_READ_ONLY = new Set(["list", "ip", "get"]);
/** Gemini review #5: the verb is the first word; an option before it (which may take a value) makes it a tart run. */
export function tartRunOf(argv: readonly string[], real: string | undefined): boolean {
	const base = (p: string) => p.slice(p.lastIndexOf("/") + 1).toLowerCase();
	if (base(argv[0] ?? "") !== "tart" && (real === undefined || base(real) !== "tart")) return false;
	const rest = argv.slice(1).map((a) => a.toLowerCase());
	if (!rest.length) return false;
	if (rest.length === 1 && ["--version", "-h", "--help"].includes(rest[0])) return false;
	return !TART_READ_ONLY.has(rest[0]);
}

/** The door-job crossing key (V33: refused for the session after No). */
export const doorJobKey = (program: string, args: readonly string[]) => crossingKey({ kind: "door-job", program, args: [...args] });

/** sandbox-exec by real path, folded (APFS). */
const SANDBOX_EXEC = "/usr/bin/sandbox-exec";

/**
 * A door job's facts and, for a refusal, the V38 line naming it. program: the program's facts on disk (undefined when the
 * door found none, or they could not be read).
 */
export function doorJobFacts(call: DoorCall, ctx: DoorCtx, x: { program?: ProgramFacts; jobsReady: boolean; hasUI: boolean }): { facts: DoorJobFacts; why?: string; key: string; real?: string } {
	const d = doorFacts(call, ctx);
	const [argv0 = "", ...args] = call.argv;
	const name = argv0.slice(argv0.lastIndexOf("/") + 1);
	const p = x.program;
	const key = doorJobKey(d.real ?? argv0, args);
	const facts: DoorJobFacts = {
		door: d.facts,
		inFlight: ctx.inflight.has(call.run),
		// A program whose facts could not be read is refused as if it set its id (fail closed).
		setid: d.real !== undefined && (p === undefined || (p.mode & 0o6000) !== 0),
		selfSandbox: d.real !== undefined && (d.real.toLowerCase() === SANDBOX_EXEC || (p !== undefined && p.appSandbox !== false)),
		tartRun: tartRunOf(call.argv, d.real),
		refusedJob: ctx.refused.has(key),
		jobsReady: x.jobsReady,
		hasUI: x.hasUI,
	};
	const whys: [boolean, string | undefined][] = [
		[!facts.inFlight || !d.facts.member, "pi-guard: the door is only for calls of this session that are running now (a job's processes cannot start a door job once its call ended; /guard jobs lists the jobs)"],
		[doorFromFacts(d.facts) === "refuse", d.why],
		[facts.setid, p === undefined ? `pi-guard: ${name}: pi-guard could not read ${d.real}, so it cannot run as a door job` : `pi-guard: ${name} is ${d.real}, a setuid or setgid program, which cannot run as a door job`],
		[facts.selfSandbox, p?.appSandbox === "unknown" ? `pi-guard: ${name}: pi-guard could not read ${d.real}'s entitlements, so it cannot run as a door job` : `pi-guard: ${name} is ${d.real}, which puts itself in a sandbox, so it cannot run as a door job`],
		[facts.tartRun && !TART_RUN_JOB, TART_RUN_WHY],
		[!d.facts.plain, `pi-guard: ${name} is the process-list helper, which cannot run as a door job`],
		[facts.refusedJob, `pi-guard: the person refused ${call.argv.join(" ")} as a door job this session; it is not asked again`],
		[!facts.jobsReady, `pi-guard: ${name}: door jobs are off right now (jobs need the sandbox, the door and the guard on, on macOS)`],
		[!facts.hasUI, `pi-guard: ${name}: a door job starts only after a person allows it, and no person is present; it did not run`],
	];
	const why = doorJobFromFacts(facts) === "refuse" ? (whys.find(([hit]) => hit)?.[1] ?? "pi-guard: refused as a door job") : undefined;
	return { facts, ...(why !== undefined ? { why } : {}), key, ...(d.real ? { real: d.real } : {}) };
}

export function doorJobVerdict(call: DoorCall, ctx: DoorCtx, x: { program?: ProgramFacts; jobsReady: boolean; hasUI: boolean }): DoorJobVerdict {
	const f = doorJobFacts(call, ctx, x);
	if (f.why !== undefined || f.real === undefined) return { kind: "refuse", why: f.why ?? "pi-guard: refused as a door job" };
	return { kind: "card", key: f.key, program: f.real, argv: [...call.argv] };
}

/**
 * OQ16 (review G1 F6.4), as measured on this Mac: exit 0 with empty stdout: no entitlements; exit 0 with a plist: true
 * only when the key com.apple.security.app-sandbox is followed by <true/>; exit 1 with "code object is not signed at all":
 * none; anything else: unknown (refused).
 */
export function appSandboxOf(code: number, stdout: string, stderr: string): boolean | "unknown" {
	if (code === 0 && stdout.trim() === "") return false;
	if (code === 0 && /<plist[\s>]/.test(stdout)) return /<key>\s*com\.apple\.security\.app-sandbox\s*<\/key>\s*<true\s*\/>/.test(stdout);
	if (code === 1 && /code object is not signed at all/.test(stderr)) return false;
	return "unknown";
}

/** codesign's answer about a program (clean env, a timeout; any failure to run is "unknown"). */
export function codesignOf(real: string): Promise<boolean | "unknown"> {
	return new Promise((resolve) =>
		execFile("/usr/bin/codesign", ["-d", "--entitlements", "-", "--xml", real], { env: {}, timeout: 10_000, maxBuffer: 1 << 20 }, (err, stdout, stderr) => {
			const code = err ? (typeof (err as { code?: unknown }).code === "number" ? (err as { code: number }).code : -1) : 0;
			resolve(appSandboxOf(code, String(stdout), String(stderr)));
		}),
	);
}

/** stat + sha256 + codesign of a real path (a regular file, not a link). Throws when it cannot be read. */
export async function programFacts(real: string, codesign: (p: string) => Promise<boolean | "unknown"> = codesignOf): Promise<ProgramFacts> {
	const l = fs.lstatSync(real);
	if (!l.isFile()) throw new Error(`${real} is not a regular file`);
	const hash = createHash("sha256");
	await new Promise<void>((resolve, reject) => {
		const s = fs.createReadStream(real);
		s.on("data", (c) => hash.update(c));
		s.on("error", reject);
		s.on("end", () => resolve());
	});
	const appSandbox = await codesign(real);
	// Gemini review #8: checked after codesign too, with every field sameProgram compares.
	const after = fs.lstatSync(real);
	if (!after.isFile() || after.dev !== l.dev || after.ino !== l.ino || after.size !== l.size || after.mtimeMs !== l.mtimeMs || after.mode !== l.mode) throw new Error(`${real} changed while it was read`);
	return { real, dev: l.dev, ino: l.ino, size: l.size, mtimeMs: l.mtimeMs, mode: l.mode, sha256: hash.digest("hex"), appSandbox };
}

/** V40: the program right before spawn is the one the card showed. */
export function sameProgram(a: ProgramFacts, b: ProgramFacts): boolean {
	return a.real === b.real && a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeMs === b.mtimeMs && a.mode === b.mode && a.sha256 === b.sha256 && a.appSandbox === b.appSandbox;
}

const sbStr = (s: string) => `"${s.replace(/[\\"]/g, (c) => `\\${c}`)}"`;

/**
 * D10, review G1: allow default; deny every write under the marker root (every session's markers and the shared control,
 * its own control among them), with a message naming the job; then file-write-data on its own marker only.
 * Owner 2026-12-22: also deny every write under the never-written list (policy.ts neverWrittenPaths: pi-guard's own state
 * with the compiled guard-door and job records, startup files, the paths pi loads code from), as the box does (V37).
 */
export function doorJobProfile(markerRoot: string, mark: string, id: string, never: readonly string[]): string {
	// Gemini review #4: each folder above the marker root (and above each never entry) as a literal, so none can be renamed
	// or removed (files in them can still be made).
	const aboveOf = (p: string) => {
		const out: string[] = [];
		for (let d = path.dirname(p); d !== path.dirname(d); d = path.dirname(d)) out.push(d);
		return out;
	};
	const above = aboveOf(markerRoot);
	const neverAbove = [...new Set(never.flatMap(aboveOf))].filter((d) => !above.includes(d) && !never.includes(d));
	const deny = (kind: "subpath" | "literal", p: string) => `(deny file-write* (${kind} ${sbStr(p)}) (with message ${sbStr(`PG-${id}`)}))`;
	return [
		"(version 1)",
		"(allow default)",
		deny("subpath", markerRoot),
		...above.map((d) => deny("literal", d)),
		...[...new Set(never)].map((p) => deny("subpath", p)),
		...neverAbove.map((d) => deny("literal", d)),
		`(allow file-write-data (literal ${sbStr(mark)}))`,
		"",
	].join("\n");
}

/** A door job's own places: <markers>/.dj-<n>/probe, /control and /profile.sb. */
export const doorJobFiles = (dir: string) => ({ dir, marker: path.join(dir, "probe"), control: path.join(dir, "control"), profile: path.join(dir, "profile.sb") });
