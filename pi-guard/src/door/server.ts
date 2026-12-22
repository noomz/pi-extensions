/**
 * SPEC-boundary I.door (T23, D1, D7, D8): the door server. It starts the session's relay (guard-door --relay), reads
 * each request the relay let in, judges it with doorVerdict, asks the person when the verdict is a card (while the boxed
 * process waits at the socket), runs the program without a shell and with a clean environment, and streams its output
 * back as frames. A refused, unanswered or closed door call gets one V38 line and an exit code; nothing else runs.
 */
import { type ChildProcess, spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { Readable, Writable } from "node:stream";
import { type DoorPlaces, jobRecordOf } from "./places.ts";
import { ownerFile } from "./sweep.ts";
import { HELPER_ARGV, helperView } from "./ps.ts";
import { boxCanWrite, type DoorCall, type DoorCtx, type DoorKind, type DoorVerdict, doorVerdict, helperName } from "./verdict.ts";
import { BUILTIN_PROGRAMS, type BuiltinCtx, type BuiltinOffer, type BuiltinProgram, builtinVerdict } from "./builtin.ts";
import { doorEnv, hostPath } from "./env.ts";
import { gitHostArgs, gitHostEnv } from "./git-host.ts";
import { neverWrittenPaths } from "../box/policy.ts";
import { doorJobFiles, doorJobProfile, doorJobVerdict, type ProgramFacts, programFacts, sameProgram } from "./job.ts";
import { type JobProc, jobRunOf, stopJobs } from "../box/jobs.ts";
import { doorFacts } from "./verdict.ts";

export { doorEnv };

export interface DoorRequest extends DoorCall {
	id: number;
	/** T24 P3.2 (D10): a door-job request (guard-door --job; the relay's own flag). */
	job?: true;
}
/** What a door card got: an answer, or why there is none (waiting: the card timed out, V28). */
export type DoorAnswer = "once" | "session" | "machine" | "no" | "waiting" | "aborted" | "no-ui";
export interface DoorCard {
	/** T24 P3.2: "door-job": a door job's card (Once only, every time). */
	door: DoorKind | "door-job";
	key: string;
	program: string;
	argv: string[];
	/** P2.2: the answers a built-in card offers, the machine an ssh call names, git's repo, a provenance note. */
	offers?: BuiltinOffer[];
	machine?: string;
	cwd?: string;
	note?: string;
	/** git: the folder, repo and remotes an exact-call answer is for (review P2.2 F11). */
	where?: string;
}
/** One door call as the run's log entry records it. */
export interface DoorRecord {
	program: string;
	args: string[];
	answer: DoorAnswer | "session-before" | "refused" | "local" | "pin";
	exit: number;
	ms: number;
	why?: string;
}
export interface DoorHooks {
	/** The verdict's context for this request, or none (doors not ready, or the session is gone): refused. P2.2: a BuiltinCtx serves the built-in doors. */
	ctx(req: DoorRequest): DoorCtx | BuiltinCtx | undefined;
	/** Shows the door card for the call's run; signal aborts when the caller hangs up. */
	ask(card: DoorCard, req: DoorRequest, signal: AbortSignal): Promise<DoorAnswer>;
	/** A card's answer, kept at once: a refusal (no) or a machine for the session. An exact call waits for started (V21). */
	answered?(card: DoorCard, answer: DoorAnswer, req: DoorRequest): void;
	/** Review P2.2 F17 (V21): the door program started; an exact call answered "session" is kept only now. */
	started?(card: DoorCard, answer: DoorAnswer, req: DoorRequest): void;
	/**
	 * Review P2.2 F13, F15: the pre-start choke point every door kind passes, read live right before a program starts:
	 * is a person present for this call (no UI: no answer given before runs anything, V17), and is the session marked
	 * by a secret read now (an automatic run asks instead). Undefined: the call or session is gone (refused).
	 */
	live?(req: DoorRequest): { hasUI: boolean; marked: boolean } | undefined;
	/** Each finished door call. */
	record?(req: DoorRequest, rec: DoorRecord): void;
}
/** T24 P3.2 (I.job, D10): what the extension gives door jobs. */
export interface DoorJobHooks {
	/** Jobs ready for this request's session right now (D3: Seatbelt, box on, guard on, doors and job places ready). */
	ready(req: DoorRequest): boolean;
	/** Reserves the next door job's id and its own folder (<markers>/.dj-<n>) and log; undefined: no job places. */
	place(): { id: string; dir: string; markerRoot: string; log: string } | undefined;
	/** The job's program runs: record it (table, record, log) before the client is answered. */
	/**
	 * The job's program runs: record it (table, record, log) before the client is answered. alive: its first process has not
	 * exited (it may not be in its sandbox yet, Gemini review #1); stop: kill its process group while it has not. False: not
	 * recorded (the session ended meanwhile, Gemini review #3): the server stops it.
	 */
	started(req: DoorRequest, job: { id: string; pid: number; program: string; argv: string[]; marker: string; control: string; log: string; alive: () => boolean; stop: () => void }): boolean;
	/** Its program exited 71 within 1 s with sandbox_apply in its log: it cannot run under the allow-all profile. */
	failed(id: string, why: string): void;
}

/** Review G1 F6.6: a door job's log, read only when it is a regular file, at most 64 KiB. */
export function readJobLog(file: string): string | undefined {
	try {
		const st = fs.lstatSync(file);
		if (!st.isFile()) return undefined;
		// Gemini review #13: never blocks (a FIFO swapped in after the lstat) and reads only what fstat says is a regular file.
		const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
		try {
			if (!fs.fstatSync(fd).isFile()) return undefined;
			const buf = Buffer.alloc(Math.min(st.size, 64 << 10));
			const n = fs.readSync(fd, buf, 0, buf.length, 0);
			return buf.subarray(0, n).toString("utf8");
		} finally {
			fs.closeSync(fd);
		}
	} catch {
		return undefined;
	}
}

export interface RelayProc {
	stdin: Writable;
	stdout: Readable;
	kill(signal?: NodeJS.Signals): void;
	once(event: "exit", fn: () => void): void;
}
export interface HelperRun {
	stdout: string;
	stderr: string;
	code: number;
	pid?: number;
}


/** The programs that get a link to the client in the session's shim folder (D4, Open question 9; no scp or rsync: owner decision 2026-12-20). */
export const SHIM_PROGRAMS = ["ps", "pgrep", "ssh", "git", "herdr"] as const;

/** One output chunk of a door program: o (stdout) or e (stderr). */
export type DoorOut = (type: "o" | "e", chunk: Buffer) => void;

/**
 * D8 (P2.2): runs a built-in door program on the host, no shell, stdin closed, env from the allowlist with SSH_AUTH_SOCK,
 * in cwd; its output streams as it comes; killed with its process group on abort. Resolves the exit code.
 */
export function runProgram(program: string, args: string[], cwd: string, signal: AbortSignal, out: DoorOut, onStart: () => void = () => {}, env: Record<string, string> = doorEnv(process.env, { builtin: true }), reap = false): Promise<number> {
	return new Promise((resolve) => {
		let child: ChildProcess;
		try {
			child = spawn(program, args, { cwd, env, stdio: ["ignore", "pipe", "pipe"], detached: true });
		} catch (e) {
			out("e", Buffer.from(`${String(e)}\n`));
			resolve(126);
			return;
		}
		const kill = () => {
			try {
				if (child.pid) process.kill(-child.pid, "SIGKILL");
			} catch {}
		};
		signal.addEventListener("abort", kill, { once: true });
		// Review P2.2 F17: "spawn" fires only once the program runs; a failed exec gives "error" and no start.
		child.once("spawn", onStart);
		child.stdout?.on("data", (d: Buffer) => out("o", d));
		child.stderr?.on("data", (d: Buffer) => out("e", d));
		child.on("error", (e) => out("e", Buffer.from(`${String(e)}\n`)));
		// D8 (P2.3), review P2.3 #10: a plain door program's group does not outlive it (no jobs until T24). Killed on "exit",
		// while the leader's pid is still its own: "close" waits for every holder of the pipes, so a child left behind with
		// stdout open would keep the call (and the group) alive.
		if (reap) child.once("exit", kill);
		child.on("close", (code) => {
			signal.removeEventListener("abort", kill);
			resolve(code ?? 126);
		});
	});
}

/** D8: runs the helper's fixed command, no shell, stdin closed, in a fixed empty folder; killed with its group on abort. */
export function runHelper(cwd: string, signal: AbortSignal, onStart: () => void = () => {}, penv: NodeJS.ProcessEnv = process.env): Promise<HelperRun> {
	return new Promise((resolve) => {
		let child: ChildProcess;
		try {
			child = spawn(HELPER_ARGV[0], HELPER_ARGV.slice(1), { cwd, env: doorEnv(penv), stdio: ["ignore", "pipe", "pipe"], detached: true });
		} catch (e) {
			resolve({ stdout: "", stderr: `${String(e)}\n`, code: 126 });
			return;
		}
		const out: Buffer[] = [];
		const err: Buffer[] = [];
		let size = 0;
		const kill = () => {
			try {
				if (child.pid) process.kill(-child.pid, "SIGKILL");
			} catch {}
		};
		signal.addEventListener("abort", kill, { once: true });
		// Review P2.3 #8: the started hook (a helper Once is listed by /guard keep) fires once the program runs.
		child.once("spawn", onStart);
		child.stdout?.on("data", (d: Buffer) => {
			size += d.length;
			if (size <= 16 << 20) out.push(d);
		});
		child.stderr?.on("data", (d: Buffer) => err.push(d));
		child.on("error", (e) => err.push(Buffer.from(`${String(e)}\n`)));
		child.on("close", (code) => {
			signal.removeEventListener("abort", kill);
			resolve({ stdout: Buffer.concat(out).toString("utf8"), stderr: Buffer.concat(err).toString("utf8"), code: code ?? 126, pid: child.pid });
		});
	});
}

/**
 * D6 (4): a program's real path on the host PATH, every dir the box can write dropped (drop). An absolute name is taken as
 * is. Undefined when not found or not executable.
 */
export function resolveOnHost(prog: string, pathVar: string | undefined, drop: (dir: string) => boolean): string | undefined {
	const real = (p: string) => {
		try {
			const r = fs.realpathSync(p);
			fs.accessSync(r, fs.constants.X_OK);
			return fs.statSync(r).isFile() ? r : undefined;
		} catch {
			return undefined;
		}
	};
	if (prog.includes("/")) return path.isAbsolute(prog) ? real(prog) : undefined;
	for (const dir of (pathVar ?? "").split(":")) {
		if (!dir || !path.isAbsolute(dir) || drop(dir)) continue;
		const r = real(path.join(dir, prog));
		if (r) return r;
	}
	return undefined;
}

/** Raw bytes per frame line (the client writes bytes, so a cut through a multibyte character is safe). */
export const FRAME_BYTES = 48 << 10;
const unb64 = (s: unknown) => (typeof s === "string" && /^[A-Za-z0-9+/=]*$/.test(s) ? Buffer.from(s, "base64").toString("utf8") : undefined);

/** Exit codes the client ends with: 126 refused (as a shell's "cannot run"), 75 waiting for the person (EX_TEMPFAIL). */
export const REFUSED_EXIT = 126;
export const WAITING_EXIT = 75;
export const WAITING_LINE = "pi-guard: waiting for the person (no answer yet); run it again to ask again";

export class DoorServer {
	private relay?: RelayProc;
	private buf = "";
	private readonly live = new Map<number, AbortController>();
	private readonly runOf = new Map<number, string>();
	private readyWait?: (ok: boolean) => void;
	/** Requests being handled (for tests and stop). */
	readonly pending = new Set<Promise<void>>();
	stopped = false;

	constructor(
		private readonly o: {
			binary: string;
			places: DoorPlaces;
			hooks: DoorHooks;
			spawnRelay?: (binary: string, args: string[]) => RelayProc;
			helper?: (cwd: string, signal: AbortSignal, onStart?: () => void) => Promise<HelperRun>;
			/** P2.2: runs a built-in door program on the host (tests pass a fake). */
			program?: (program: string, args: string[], cwd: string, signal: AbortSignal, out: DoorOut, onStart: () => void, env?: Record<string, string>, reap?: boolean) => Promise<number>;
			/** P2.3: the environment a plain door program's env and PATH are read from (tests pass a fake; default process.env). */
			penv?: NodeJS.ProcessEnv;
			readyMs?: number;
			/** Review 2, finding 7: the relay exited on its own (not by stop): the server has stopped itself. */
			onExit?: () => void;
			/** T24 (D8, review G1 F5.3): when the relay exits on its own, keep the markers, owner and job record (jobs may live). */
			keepMarkers?: () => boolean;
			/** T24 (D9, review G1 F4.1): pi's kernel start time, written into the owner record beside its pid. */
			ownerStart?: string;
			/** T24 P3.2: door jobs (none: a door-job request is refused). */
			jobs?: DoorJobHooks;
			/** T24 P3.2: a door job's program facts (tests pass a fake). */
			programFacts?: (real: string) => Promise<ProgramFacts>;
			/** T24 P3.2: sandbox-exec (tests name a missing one for a spawn error). */
			sandboxExec?: string;
			/** Is this pid alive (the sweep of stale door places; tests pass a fake). */
			alive?: (pid: number) => boolean;
		},
	) {}

	/**
	 * D8, review P2.3 #5: the fixed empty folder door programs run in: outside DOOR_HOME (which the box can read and every
	 * session shares), mode 0555 so a program cannot leave a file there by a relative name, shared by sessions and never
	 * removed. Checked before each spawn (workDirWhy).
	 */
	get workDir(): string {
		return path.join(path.dirname(this.o.places.home), "pi-guard-cwd");
	}

	/** Review P2.3 #5: why the work folder is not an empty read-only folder of this user that the box cannot write, or undefined. */
	private workDirWhy(ctx: DoorCtx | BuiltinCtx): string | undefined {
		const dir = this.workDir;
		try {
			const st = fs.lstatSync(dir);
			if (!st.isDirectory() || st.isSymbolicLink()) return `${dir} is not a folder`;
			if ((st.mode & 0o777) !== 0o555) return `${dir} is not read-only (mode ${(st.mode & 0o777).toString(8)})`;
			if (typeof process.getuid === "function" && st.uid !== process.getuid()) return `${dir} is not this user's`;
			if (fs.readdirSync(dir).length) return `${dir} is not empty`;
			if (boxCanWrite(dir, ctx)) return `the sandbox can write ${dir}`;
		} catch (e) {
			return `${dir} cannot be read (${e instanceof Error ? e.message : String(e)})`;
		}
		return undefined;
	}

	/** Makes the session's folders and program links, starts the relay; resolves true once it listens. */
	async start(): Promise<boolean> {
		const p = this.o.places;
		try {
			// The owner record first, so another start's sweep never takes this start's places for stale ones.
			fs.mkdirSync(path.dirname(p.socket), { recursive: true, mode: 0o700 });
			fs.writeFileSync(ownerFile(p), JSON.stringify(this.owner()), { mode: 0o600 });
		} catch {
			return false;
		}
		// T24 (review G1 F4.5): no sweep here any more. The session start sweeps once the leftover check has run, so a dead
		// session's markers are scanned (and its jobs stopped) before its places go.
		if (this.stopped) return false;
		try {
			for (const d of [path.dirname(p.socket), p.markers]) fs.mkdirSync(d, { recursive: true, mode: 0o700 });
			// mkdir's mode is masked by umask: chmod after it. An existing folder is left as it is (workDirWhy checks it).
			if (!fs.existsSync(this.workDir)) {
				fs.mkdirSync(this.workDir, { recursive: true, mode: 0o555 });
				fs.chmodSync(this.workDir, 0o555);
			}
			fs.rmSync(p.shims, { recursive: true, force: true });
			fs.mkdirSync(p.shims, { recursive: true, mode: 0o755 });
			for (const name of SHIM_PROGRAMS) fs.symlinkSync(this.o.binary, path.join(p.shims, name));
			// T24 P3.2 (OQ9): guard-door itself, first on the box PATH, so a call can ask for a door job (guard-door --job).
			fs.symlinkSync(this.o.binary, path.join(p.shims, "guard-door"));
			if (!fs.existsSync(p.control)) fs.writeFileSync(p.control, "", { mode: 0o600 });
		} catch {
			return false;
		}
		const spawnRelay =
			this.o.spawnRelay ??
			((binary: string, args: string[]) => spawn(binary, args, { stdio: ["pipe", "pipe", "ignore"] }) as unknown as RelayProc);
		let relay: RelayProc;
		try {
			relay = spawnRelay(this.o.binary, ["--relay", p.socket, p.markers, p.control]);
		} catch {
			return false;
		}
		this.relay = relay;
		const relayPid = (relay as { pid?: number }).pid;
		if (relayPid) try {
			fs.writeFileSync(ownerFile(p), JSON.stringify(this.owner(relayPid)), { mode: 0o600 });
		} catch {}
		relay.stdout.setEncoding?.("utf8");
		relay.stdout.on("data", (d: string | Buffer) => this.feed(String(d)));
		relay.once("exit", () => {
			this.readyWait?.(false);
			this.abortAll();
			// Review 2, finding 7: a relay that dies leaves no door behind that the session still routes to.
			if (this.stopped) return;
			this.stop({ keepMarkers: this.o.keepMarkers?.() === true });
			this.o.onExit?.();
		});
		(relay.stdin as Writable & { on?: Writable["on"] }).on?.("error", () => undefined);
		return new Promise<boolean>((resolve) => {
			const t = setTimeout(() => resolve(false), this.o.readyMs ?? 5_000);
			this.readyWait = (ok) => {
				clearTimeout(t);
				this.readyWait = undefined;
				resolve(ok);
			};
		});
	}

	/**
	 * T23 P2.4 (I.door): a link to the client for one more program, so its next call from the box asks at its plain door.
	 * Only a plain name (no path, no dot first); false when the server is not running or the link cannot be made.
	 */
	addShim(name: string): boolean {
		if (this.stopped || !this.relay || !/^[A-Za-z0-9_+-][A-Za-z0-9._+-]{0,63}$/.test(name)) return false;
		const link = path.join(this.o.places.shims, name);
		try {
			if (fs.lstatSync(link, { throwIfNoEntry: false })) return fs.readlinkSync(link) === this.o.binary;
			fs.symlinkSync(this.o.binary, link);
			return true;
		} catch {
			return false;
		}
	}

	/** The owner record: pi's pid (the field stays "pid", review G1 F4.3), its start time when known, the relay's pid. */
	private owner(relay?: number): { pid: number; start?: string; relay?: number } {
		return { pid: process.pid, ...(this.o.ownerStart ? { start: this.o.ownerStart } : {}), ...(relay ? { relay } : {}) };
	}

	/**
	 * Closes the relay's stdin (it removes the socket and exits), aborts every open door call, and removes the links. T24
	 * (D8): keepMarkers keeps the markers folder, the owner record and the job record, for jobs that still run.
	 */
	stop(o: { keepMarkers?: boolean } = {}): void {
		if (this.stopped) return;
		this.stopped = true;
		this.abortAll();
		try {
			this.relay?.stdin.end();
		} catch {}
		const relay = this.relay;
		if (relay) setTimeout(() => relay.kill("SIGKILL"), 1_000).unref?.();
		try {
			fs.rmSync(this.o.places.shims, { recursive: true, force: true });
			if (o.keepMarkers) return;
			fs.rmSync(this.o.places.markers, { recursive: true, force: true });
			fs.rmSync(ownerFile(this.o.places), { force: true });
			fs.rmSync(jobRecordOf(this.o.places), { force: true });
		} catch {}
	}

	private abortAll(): void {
		for (const ac of this.live.values()) ac.abort();
		this.live.clear();
	}

	/** D7: the call of run runId ended: its open door cards close and its door processes are killed. */
	abortRun(runId: string): void {
		for (const [id, run] of this.runOf) if (run === runId) this.live.get(id)?.abort();
	}

	/** One chunk of the relay's stdout. */
	feed(chunk: string): void {
		this.buf += chunk;
		let i: number;
		while ((i = this.buf.indexOf("\n")) >= 0) {
			const line = this.buf.slice(0, i);
			this.buf = this.buf.slice(i + 1);
			this.line(line);
		}
	}

	private line(line: string): void {
		let m: { ready?: boolean; id?: unknown; gone?: boolean; run?: unknown; pid?: unknown; cwd?: unknown; argv?: unknown; job?: unknown };
		try {
			m = JSON.parse(line);
		} catch {
			return;
		}
		if (m.ready === true) return this.readyWait?.(true);
		if (typeof m.id !== "number" || !Number.isInteger(m.id)) return;
		if (m.gone === true) {
			this.live.get(m.id)?.abort();
			return;
		}
		const argv = Array.isArray(m.argv) ? m.argv.map(unb64) : [];
		const cwd = unb64(m.cwd);
		// Review 2, finding 5: a NUL in a word would cut the path a program opens short of the name the checks read.
		if (typeof m.run !== "string" || typeof m.pid !== "number" || cwd === undefined || cwd.includes("\0") || !argv.length || argv.some((a) => a === undefined || a.includes("\0"))) {
			this.send(m.id, "e", "pi-guard: bad door request\n");
			this.exit(m.id, REFUSED_EXIT);
			return;
		}
		const req: DoorRequest = { id: m.id, run: m.run, pid: m.pid, cwd, argv: argv as string[], ...(m.job === true ? { job: true as const } : {}) };
		const ac = new AbortController();
		this.live.set(req.id, ac);
		this.runOf.set(req.id, req.run);
		const job = this.handle(req, ac.signal).finally(() => {
			this.live.delete(req.id);
			this.runOf.delete(req.id);
			this.pending.delete(job);
		});
		this.pending.add(job);
	}

	/** One frame line per FRAME_BYTES slice: the relay reads lines of at most 4 MiB, so a big output goes in many. */
	private send(id: number, type: "o" | "e" | "l", text: string | Buffer): void {
		const bytes = typeof text === "string" ? Buffer.from(text, "utf8") : text;
		for (let at = 0; at < bytes.length; at += FRAME_BYTES) this.write(`${id} ${type} ${bytes.subarray(at, at + FRAME_BYTES).toString("base64")}\n`);
	}

	private exit(id: number, code: number): void {
		this.write(`${id} x ${code}\n`);
	}

	private write(s: string): void {
		try {
			if (!this.stopped) this.relay?.stdin.write(s);
		} catch {}
	}

	private refuse(req: DoorRequest, why: string, answer: DoorRecord["answer"], t0: number, code = REFUSED_EXIT): void {
		this.send(req.id, "e", `${why}\n`);
		this.exit(req.id, code);
		this.o.hooks.record?.(req, { program: req.argv[0], args: req.argv.slice(1), answer, exit: code, ms: Math.round(performance.now() - t0), why });
	}

	private async handle(req: DoorRequest, signal: AbortSignal): Promise<void> {
		const t0 = performance.now();
		const ctx = this.o.hooks.ctx(req);
		const name = path.basename(req.argv[0]);
		if (!ctx) return this.refuse(req, "pi-guard: the door is closed (this session's doors are not ready)", "refused", t0);
		// T24 P3.2 (D10, review G1 F6.1): a door job branches before the built-in dispatch: ssh or git as a door job is refused there.
		if (req.job) return this.handleJob(req, ctx, signal, t0);
		let v: DoorVerdict;
		// P2.2: ssh, scp, rsync and git by the name the box called (the verdict checks the resolved program's family too).
		const family = name.toLowerCase();
		const builtin = BUILTIN_PROGRAMS.has(family) && "machines" in ctx ? (family as BuiltinProgram) : undefined;
		try {
			v = builtin ? await builtinVerdict(req, builtin, ctx as BuiltinCtx) : doorVerdict(req, ctx);
		} catch (e) {
			return this.refuse(req, `pi-guard: ${name}: the door could not check this call (${e instanceof Error ? e.message : String(e)})`, "refused", t0);
		}
		if (v.kind === "refuse") return this.refuse(req, v.why, "refused", t0);
		if (signal.aborted) return this.refuse(req, `pi-guard: ${name}: the call ended; nothing ran`, "aborted", t0);
		// P2.2: a local git execs in the box: the client runs the host program's absolute path, never through PATH.
		if (v.kind === "run" && v.answer === "local") {
			this.send(req.id, "l", v.program);
			this.o.hooks.record?.(req, { program: req.argv[0], args: req.argv.slice(1), answer: "local", exit: 0, ms: Math.round(performance.now() - t0) });
			return;
		}
		// Review P2.2 F13, F15: the choke point, read live. With no person present, nothing answered before (a machine, an
		// exact call, a resumed answer) runs: aeb7e07 refused these without UI. A session marked since the verdict asks.
		const live = this.o.hooks.live ? this.o.hooks.live(req) : { hasUI: true, marked: false };
		if (!live) return this.refuse(req, "pi-guard: the door is closed (the call or the session ended)", "refused", t0);
		const at = atChoke(v, live);
		if (at === "no-ui") return this.refuse(req, noUi(name), "no-ui", t0);
		if (at === "card" && v.kind === "run") v = { kind: "card", door: v.door, key: v.key, program: v.program, argv: v.argv, ...(v.door === "builtin" ? { offers: ["once" as const] } : {}), ...(v.cwd ? { cwd: v.cwd } : {}), ...(v.machine !== undefined ? { machine: v.machine } : {}), ...(v.where !== undefined ? { where: v.where } : {}) };
		const card: DoorCard = { door: v.door, key: v.key, program: v.program, argv: v.argv, ...(v.kind === "card" && v.offers ? { offers: v.offers } : {}), ...(v.kind === "card" && v.note ? { note: v.note } : {}), ...(v.machine !== undefined ? { machine: v.machine } : {}), ...(v.cwd ? { cwd: v.cwd } : {}), ...(v.where !== undefined ? { where: v.where } : {}) };
		let answer: DoorRecord["answer"] = v.kind === "run" ? (v.answer === "pin" || v.answer === "machine" ? v.answer : "session-before") : "no-ui";
		/** No card in this request: the run rides an answer given before, so the live state is read again before it starts. */
		const automatic = v.kind === "run";
		if (v.kind === "card") {
			try {
				answer = await this.o.hooks.ask(card, req, signal);
			} catch {
				answer = "aborted";
			}
			if (signal.aborted && (answer === "once" || answer === "session" || answer === "machine")) answer = "aborted";
			this.o.hooks.answered?.(card, answer, req);
			if (answer === "no") return this.refuse(req, `pi-guard: the person refused ${what(card)}; ${name} did not run and is not asked again this session`, "no", t0);
			if (answer === "waiting") return this.refuse(req, WAITING_LINE, "waiting", t0, WAITING_EXIT);
			if (answer === "aborted") return this.refuse(req, `pi-guard: the card about ${what(card)} was closed (stopped); ${name} did not run`, "aborted", t0);
			if (answer === "no-ui") return this.refuse(req, noUi(name), "no-ui", t0);
		}
		if (signal.aborted) return this.refuse(req, `pi-guard: ${name}: the call ended; nothing ran`, "aborted", t0);
		// Review P2.2 F10: git's checks again, right before host git starts (the card may have been open a while): the repo's
		// config under the door's setup, its identity and the preflight are read anew.
		// Review P2.3 #1, Codex P2.4 #3 (V40): every door kind (helper, plain, ssh, git) runs its verdict again on a fresh
		// context right before its program starts: a path argument or -i key swapped for a link, a program that resolves
		// elsewhere now, a key refused meanwhile, a boundary that changed. A refusal, or a key, program, argv, folder or
		// machine that moved since the card, refuses. The program's PATH is built from this fresh context. What is left: a file
		// changed in the moment between this read and the program's own open (stated in the plan).
		const now = this.o.hooks.ctx(req);
		if (!now) return this.refuse(req, "pi-guard: the door is closed (the call or the session ended)", "refused", t0);
		const failed = (e: unknown): DoorVerdict => ({ kind: "refuse", why: `pi-guard: ${name}: the door could not check this call again (${e instanceof Error ? e.message : String(e)})` });
		let again: DoorVerdict;
		if (builtin) again = "machines" in now ? await builtinVerdict(req, builtin, now as BuiltinCtx).catch(failed) : { kind: "refuse", why: "pi-guard: the door is closed (the call or the session ended)" };
		else
			try {
				again = doorVerdict(req, now);
			} catch (e) {
				again = failed(e);
			}
		if (again.kind === "refuse") return this.refuse(req, again.why, "refused", t0);
		if (again.door !== v.door || again.key !== v.key || again.program !== v.program || again.cwd !== v.cwd || again.machine !== v.machine || JSON.stringify(again.argv) !== JSON.stringify(v.argv))
			return this.refuse(req, builtin === "git" ? "pi-guard: git: the repo changed while its card was open (its config, remotes or folder); nothing ran; run it again to ask again" : `pi-guard: ${name}: the call changed while its card was open (its program, a path it names, or the session's folders); nothing ran; run it again to ask again`, "refused", t0);
		if (automatic && again.kind !== "run") return this.refuse(req, CHANGED_LINE(name), "refused", t0);
		const fresh = now;
		// Review P2.3 #5: a door program that runs in the shared work folder finds it empty and read-only.
		const inWorkDir = v.door !== "builtin" || !v.cwd;
		const dirWhy = inWorkDir ? this.workDirWhy(fresh) : undefined;
		if (dirWhy) return this.refuse(req, `pi-guard: ${name}: the door's empty folder is not as it must be (${dirWhy}); nothing ran`, "refused", t0);
		// Review P2.2 F15: an automatic run reads the live state once more after every await above, right before it starts.
		if (automatic) {
			const now = this.o.hooks.live ? this.o.hooks.live(req) : { hasUI: true, marked: false };
			if (!now || v.kind !== "run" || atChoke(v, now) !== "run") return this.refuse(req, CHANGED_LINE(name), "refused", t0);
		}
		if (signal.aborted) return this.refuse(req, `pi-guard: ${name}: the call ended; nothing ran`, "aborted", t0);
		// Review F8c: answered, so the client stops its wait between frames; the call's end still kills the program (abortRun).
		this.write(`${req.id} s\n`);
		if (v.door === "builtin") {
			// D8 (P2.2): no shell, stdin closed, SSH_AUTH_SOCK; git with its host config and flags (v.argv is the canonical call).
			const isGit = path.basename(v.program) === "git";
			const args = isGit ? [...gitHostArgs(this.o.places.home), ...v.argv.slice(1)] : v.argv.slice(1);
			// A program the door runs looks up others on PATH (git: ssh, its remote helpers): never in a folder the box can write.
			const base = { ...doorEnv(process.env, { builtin: true }), PATH: hostPath(process.env.PATH, (dir) => boxCanWrite(dir, fresh)) };
			const env = isGit ? gitHostEnv(base, this.o.places.home) : base;
			const shown = answer;
			const code = await (this.o.program ?? runProgram)(v.program, args, v.cwd ?? this.workDir, signal, (type, chunk) => this.send(req.id, type, chunk), () => this.o.hooks.started?.(card, shown as DoorAnswer, req), env);
			if (signal.aborted) return this.refuse(req, `pi-guard: ${name}: the call ended; it was stopped`, "aborted", t0);
			this.exit(req.id, code);
			this.o.hooks.record?.(req, { program: req.argv[0], args: req.argv.slice(1), answer, exit: code, ms: Math.round(performance.now() - t0) });
			return;
		}
		if (v.door === "plain") {
			// D8 (P2.3, give-up 7): the resolved program, no shell, stdin closed, in the fixed empty folder, an env from the
			// allowlist (herdr: its socket only, never pi's pane), a PATH without folders the box can write; its group is
			// killed when it exits. It passed the same choke point as every door (the live mark, no person: no run).
			const penv = this.o.penv ?? process.env;
			const herdr = path.basename(v.program).toLowerCase() === "herdr";
			const env = { ...doorEnv(penv, { herdr }), PATH: hostPath(penv.PATH, (dir) => boxCanWrite(dir, fresh)) };
			const shown = answer;
			const code = await (this.o.program ?? runProgram)(v.program, v.argv.slice(1), this.workDir, signal, (type, chunk) => this.send(req.id, type, chunk), () => this.o.hooks.started?.(card, shown as DoorAnswer, req), env, true);
			if (signal.aborted) return this.refuse(req, `pi-guard: ${name}: the call ended; it was stopped. To keep a program running after its call, start it as a door job: guard-door --job ${name} <args> (a card each time; /guard jobs lists it)`, "aborted", t0);
			this.exit(req.id, code);
			this.o.hooks.record?.(req, { program: req.argv[0], args: req.argv.slice(1), answer, exit: code, ms: Math.round(performance.now() - t0) });
			return;
		}
		// The process-list helper.
		const shownHelper = answer;
		const r = await (this.o.helper ?? runHelper)(this.workDir, signal, () => this.o.hooks.started?.(card, shownHelper as DoorAnswer, req));
		// After "s" the client waits for "x" with no timeout of its own: an ended call still sends one.
		if (signal.aborted) return this.refuse(req, `pi-guard: ${name}: the call ended; the process list was stopped`, "aborted", t0);
		// Review 2, finding 3: the view follows the program the host resolves (PGREP is pgrep), not the name as typed.
		const view = r.code === 0 ? await helperView(helperName(req, ctx), req.argv.slice(1), r.stdout, r.pid) : { out: "", err: r.stderr || `pi-guard: the process list failed (exit ${r.code})\n`, code: r.code };
		this.send(req.id, "o", view.out);
		this.send(req.id, "e", view.err);
		this.exit(req.id, view.code);
		this.o.hooks.record?.(req, { program: req.argv[0], args: req.argv.slice(1), answer, exit: view.code, ms: Math.round(performance.now() - t0) });
	}

	/**
	 * T24 P3.2 (I.job, I.keep, V23, V33, V40; D10): a door job. The verdict (every plain-door check, then setuid, self-
	 * sandboxing, tart run, the helper, a refused key, jobs off, no person); a card every time (Once or No); then, right
	 * before spawn, a fresh context, fresh door facts and program facts, the same key, program and argv, the same program on
	 * disk (sameProgram), the work folder, a person present and jobs ready. Its own folder, marker, control and profile;
	 * spawned detached under sandbox-exec, stdin closed, output to its log, env and folder of a plain door, never killed at
	 * the call's end (no abort signal, no reap). Recorded before the client hears it started.
	 */
	private async handleJob(req: DoorRequest, ctx: DoorCtx | BuiltinCtx, signal: AbortSignal, t0: number): Promise<void> {
		const name = path.basename(req.argv[0]);
		const jobs = this.o.jobs;
		if (!jobs) return this.refuse(req, `pi-guard: ${name}: door jobs are off this session`, "refused", t0);
		const facts = this.o.programFacts ?? ((real: string) => programFacts(real));
		const read = async (c: DoorCtx | BuiltinCtx) => {
			const real = doorFacts(req, c).real;
			try {
				return real ? await facts(real) : undefined;
			} catch {
				return undefined;
			}
		};
		const live = this.o.hooks.live ? this.o.hooks.live(req) : { hasUI: true, marked: false };
		// Gemini review #7, #12: every check that needs no read of the program first (a run not in flight gets its own line,
		// a box-writable or refused program is never hashed), the program taken as fine here; its own checks follow.
		const assumed: ProgramFacts = { real: "", dev: 0, ino: 0, size: 0, mtimeMs: 0, mode: 0o100755, sha256: "", appSandbox: false };
		let pre: ReturnType<typeof doorJobVerdict>;
		try {
			pre = doorJobVerdict(req, ctx, { program: assumed, jobsReady: jobs.ready(req), hasUI: live?.hasUI ?? false });
		} catch (e) {
			return this.refuse(req, `pi-guard: ${name}: the door could not check this door job (${e instanceof Error ? e.message : String(e)})`, "refused", t0);
		}
		if (pre.kind === "refuse") return this.refuse(req, pre.why, "refused", t0);
		if (!live) return this.refuse(req, "pi-guard: the door is closed (the call or the session ended)", "refused", t0);
		const program = await read(ctx);
		let v: ReturnType<typeof doorJobVerdict>;
		try {
			v = doorJobVerdict(req, ctx, { ...(program ? { program } : {}), jobsReady: jobs.ready(req), hasUI: live.hasUI });
		} catch (e) {
			return this.refuse(req, `pi-guard: ${name}: the door could not check this door job (${e instanceof Error ? e.message : String(e)})`, "refused", t0);
		}
		if (v.kind === "refuse") return this.refuse(req, v.why, "refused", t0);
		const card: DoorCard = { door: "door-job", key: v.key, program: v.program, argv: v.argv };
		let answer: DoorAnswer;
		try {
			answer = await this.o.hooks.ask(card, req, signal);
		} catch {
			answer = "aborted";
		}
		if (signal.aborted && answer !== "no") answer = "aborted";
		this.o.hooks.answered?.(card, answer, req);
		if (answer === "no") return this.refuse(req, `pi-guard: the person refused ${what(card)} as a door job; it did not start and is not asked again this session`, "no", t0);
		if (answer === "waiting") return this.refuse(req, WAITING_LINE, "waiting", t0, WAITING_EXIT);
		if (answer === "no-ui") return this.refuse(req, noUi(name), "no-ui", t0);
		if (answer !== "once") return this.refuse(req, `pi-guard: the card about ${what(card)} was closed (stopped); ${name} did not start`, "aborted", t0);
		// V40: everything again, right before spawn. Gemini review #8: the program is read first; the session state is read
		// after that await, and from there to the spawn nothing waits.
		const before = this.o.hooks.ctx(req);
		if (!before) return this.refuse(req, "pi-guard: the door is closed (the call or the session ended)", "refused", t0);
		const program2 = await read(before);
		const now = this.o.hooks.ctx(req);
		const live2 = this.o.hooks.live ? this.o.hooks.live(req) : { hasUI: true, marked: false };
		if (!now || !live2) return this.refuse(req, "pi-guard: the door is closed (the call or the session ended)", "refused", t0);
		let again: ReturnType<typeof doorJobVerdict>;
		try {
			again = doorJobVerdict(req, now, { ...(program2 ? { program: program2 } : {}), jobsReady: jobs.ready(req), hasUI: live2.hasUI });
		} catch (e) {
			again = { kind: "refuse", why: `pi-guard: ${name}: the door could not check this door job again (${e instanceof Error ? e.message : String(e)})` };
		}
		if (again.kind === "refuse") return this.refuse(req, again.why, "refused", t0);
		if (again.key !== v.key || again.program !== v.program || JSON.stringify(again.argv) !== JSON.stringify(v.argv) || !program || !program2 || !sameProgram(program, program2) || program2.real !== again.program)
			return this.refuse(req, `pi-guard: ${name}: the program changed while the card was open (or a path it names, or the session's folders); nothing started; run it again to ask again`, "refused", t0);
		const dirWhy = this.workDirWhy(now);
		if (dirWhy) return this.refuse(req, `pi-guard: ${name}: the door's empty folder is not as it must be (${dirWhy}); nothing started`, "refused", t0);
		if (signal.aborted) return this.refuse(req, `pi-guard: ${name}: the call ended; nothing started`, "aborted", t0);
		const place = jobs.place();
		if (!place) return this.refuse(req, `pi-guard: ${name}: no place for a door job this session; nothing started`, "refused", t0);
		const f = doorJobFiles(place.dir);
		let fd: number | undefined;
		const undo = () => {
			try {
				if (fd !== undefined) fs.closeSync(fd);
			} catch {}
			fd = undefined;
			fs.rmSync(place.dir, { recursive: true, force: true });
		};
		try {
			fs.mkdirSync(place.dir, { recursive: false, mode: 0o700 });
			fs.writeFileSync(f.marker, "", { mode: 0o400, flag: "wx" });
			fs.writeFileSync(f.control, "", { mode: 0o600, flag: "wx" });
			fs.writeFileSync(f.profile, doorJobProfile(place.markerRoot, f.marker, place.id, neverWrittenPaths(now.env)), { mode: 0o600, flag: "wx" });
			fs.mkdirSync(path.dirname(place.log), { recursive: true, mode: 0o700 });
			fd = fs.openSync(place.log, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_NOFOLLOW, 0o600);
		} catch (e) {
			undo();
			return this.refuse(req, `pi-guard: ${name}: the door job's places could not be made (${e instanceof Error ? e.message : String(e)}); nothing started`, "refused", t0);
		}
		const penv = this.o.penv ?? process.env;
		const env = { ...doorEnv(penv), PATH: hostPath(penv.PATH, (dir) => boxCanWrite(dir, now)) };
		let child: ChildProcess;
		try {
			child = spawn(this.o.sandboxExec ?? "/usr/bin/sandbox-exec", ["-f", f.profile, v.program, ...v.argv.slice(1)], { cwd: this.workDir, env, detached: true, stdio: ["ignore", fd, fd] });
		} catch (e) {
			undo();
			return this.refuse(req, `pi-guard: ${name}: the door job could not start (${e instanceof Error ? e.message : String(e)})`, "refused", t0);
		}
		const t1 = performance.now();
		const exited = () => child.exitCode !== null || child.signalCode !== null;
		const stop = () => {
			try {
				if (child.pid && !exited()) process.kill(-child.pid, "SIGKILL");
			} catch {}
		};
		// D10: exit 71 within 1 s with sandbox_apply in its log: a program that puts itself in a sandbox. Listening before
		// any await (Gemini review #2).
		child.once("exit", (code) => {
			if (code !== 71 || performance.now() - t1 > 1_000) return;
			if (!readJobLog(place.log)?.includes("sandbox_apply")) return;
			jobs.failed(place.id, `pi-guard: ${name} cannot run under the allow-all profile (it puts itself in a sandbox); refused as a job`);
		});
		const ok = await new Promise<boolean>((resolve) => {
			child.once("spawn", () => resolve(true));
			child.once("error", () => resolve(false));
		});
		try {
			if (fd !== undefined) fs.closeSync(fd);
		} catch {}
		fd = undefined;
		if (!ok || !child.pid) {
			undo();
			return this.refuse(req, `pi-guard: ${name}: the door job could not start (sandbox-exec did not run)`, "refused", t0);
		}
		child.unref();
		const kept = !this.stopped && jobs.started(req, { id: place.id, pid: child.pid, program: v.program, argv: [...v.argv], marker: f.marker, control: f.control, log: place.log, alive: () => !exited(), stop });
		if (!kept) {
			// Gemini review #3: the session ended (or the doors stopped) while it started: nothing may run unlisted. Its group
			// first, then (advisor follow-up) by its own marker, which finds what it forked into another session; the folder
			// goes only when nothing is left, else it stays for the next session's leftover scan.
			stop();
			let left: JobProc[] | undefined;
			try {
				left = await stopJobs(jobRunOf(this.o.binary), f.control, [f.marker], 500);
			} catch {
				left = undefined;
			}
			if (left?.length === 0) {
				undo();
				return this.refuse(req, `pi-guard: ${name}: the session ended while it started; it was stopped`, "aborted", t0);
			}
			return this.refuse(req, `pi-guard: ${name}: the session ended while it started; it was stopped, but ${left ? `pids ${left.map((p) => p.pid).join(", ")} still run` : "the check after the stop failed"}; its marker stays at ${f.marker}`, "aborted", t0);
		}
		this.write(`${req.id} s\n`);
		this.send(req.id, "o", `pi-guard: door job ${place.id} started (pid ${child.pid}); output: ${place.log}. /guard jobs lists it; it stops when the session ends.\n`);
		this.exit(req.id, 0);
		this.o.hooks.record?.(req, { program: req.argv[0], args: req.argv.slice(1), answer: "once", exit: 0, ms: Math.round(performance.now() - t0) });
	}
}

/**
 * Review P2.2 F13, F15 (V17): the choke point's rule, pure. With no person present only a local exec (in the box) and a
 * sandbox pin (as aeb7e07's sandboxCoverage) run; a run on an earlier answer and a card are refused. A session marked
 * since the verdict asks before an automatic run.
 */
export function atChoke(v: Exclude<DoorVerdict, { kind: "refuse" }>, live: { hasUI: boolean; marked: boolean }): "local" | "run" | "card" | "no-ui" {
	if (v.kind === "run" && v.answer === "local") return "local";
	if (v.kind === "run" && v.answer === "pin") return "run";
	if (!live.hasUI) return "no-ui";
	return v.kind === "card" || live.marked ? "card" : "run";
}

/** V38: an automatic run whose session changed (a secret was read, the person left) while its checks ran. */
const CHANGED_LINE = (name: string) => `pi-guard: ${name}: the session changed while this call was checked (a secret was read, or no person is present); nothing ran; run it again to be asked`;

/** V38: a door call that needs a person when none is present. */
const noUi = (name: string) => `pi-guard: ${name} runs outside the sandbox only after a person allows it at its door, and no person is present; it did not run`;

/** What a door card asks about, in the agent's words (V38). */
export function what(card: Pick<DoorCard, "door" | "program" | "argv">): string {
	return card.door === "helper" ? "the process list" : `${card.program} ${card.argv.slice(1).join(" ")}`.trim();
}
