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
import type { DoorPlaces } from "./places.ts";
import { ownerFile, sweepStale } from "./sweep.ts";
import { HELPER_ARGV, helperView } from "./ps.ts";
import { type DoorCall, type DoorCtx, type DoorKind, type DoorVerdict, doorVerdict, helperName } from "./verdict.ts";

export interface DoorRequest extends DoorCall {
	id: number;
}
/** What a door card got: an answer, or why there is none (waiting: the card timed out, V28). */
export type DoorAnswer = "once" | "session" | "no" | "waiting" | "aborted" | "no-ui";
export interface DoorCard {
	door: DoorKind;
	key: string;
	program: string;
	argv: string[];
}
/** One door call as the run's log entry records it. */
export interface DoorRecord {
	program: string;
	args: string[];
	answer: DoorAnswer | "session-before" | "refused";
	exit: number;
	ms: number;
	why?: string;
}
export interface DoorHooks {
	/** The verdict's context for this request, or none (doors not ready, or the session is gone): refused. */
	ctx(req: DoorRequest): DoorCtx | undefined;
	/** Shows the door card for the call's run; signal aborts when the caller hangs up. */
	ask(card: DoorCard, req: DoorRequest, signal: AbortSignal): Promise<DoorAnswer>;
	/** A card's answer, to keep (session) or refuse (no) in the session. */
	answered?(card: DoorCard, answer: DoorAnswer, req: DoorRequest): void;
	/** Each finished door call. */
	record?(req: DoorRequest, rec: DoorRecord): void;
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

/** D8: the door process's environment, from an allowlist. */
export function doorEnv(penv: NodeJS.ProcessEnv): Record<string, string> {
	const out: Record<string, string> = { TERM: "dumb" };
	for (const [k, v] of Object.entries(penv)) if (v !== undefined && (["HOME", "USER", "LOGNAME", "LANG", "PATH"].includes(k) || k.startsWith("LC_"))) out[k] = v;
	return out;
}

/** D8: runs the helper's fixed command, no shell, stdin closed, in a fixed empty folder; killed with its group on abort. */
export function runHelper(cwd: string, signal: AbortSignal, penv: NodeJS.ProcessEnv = process.env): Promise<HelperRun> {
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
			helper?: (cwd: string, signal: AbortSignal) => Promise<HelperRun>;
			readyMs?: number;
			/** Review 2, finding 7: the relay exited on its own (not by stop): the server has stopped itself. */
			onExit?: () => void;
			/** Is this pid alive (the sweep of stale door places; tests pass a fake). */
			alive?: (pid: number) => boolean;
		},
	) {}

	/** The fixed empty folder door programs run in (D8). */
	get workDir(): string {
		return path.join(this.o.places.home, "cwd");
	}

	/** Makes the session's folders and program links, starts the relay; resolves true once it listens. */
	async start(): Promise<boolean> {
		const p = this.o.places;
		try {
			// The owner record first, so another start's sweep never takes this start's places for stale ones.
			fs.mkdirSync(path.dirname(p.socket), { recursive: true, mode: 0o700 });
			fs.writeFileSync(ownerFile(p), JSON.stringify({ pid: process.pid }), { mode: 0o600 });
		} catch {
			return false;
		}
		await sweepStale(p, this.o.alive ? { alive: this.o.alive } : {}).catch(() => []);
		if (this.stopped) return false;
		try {
			for (const d of [path.dirname(p.socket), p.markers]) fs.mkdirSync(d, { recursive: true, mode: 0o700 });
			fs.mkdirSync(this.workDir, { recursive: true, mode: 0o755 });
			fs.rmSync(p.shims, { recursive: true, force: true });
			fs.mkdirSync(p.shims, { recursive: true, mode: 0o755 });
			for (const name of ["ps", "pgrep"]) fs.symlinkSync(this.o.binary, path.join(p.shims, name));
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
			fs.writeFileSync(ownerFile(p), JSON.stringify({ pid: process.pid, relay: relayPid }), { mode: 0o600 });
		} catch {}
		relay.stdout.setEncoding?.("utf8");
		relay.stdout.on("data", (d: string | Buffer) => this.feed(String(d)));
		relay.once("exit", () => {
			this.readyWait?.(false);
			this.abortAll();
			// Review 2, finding 7: a relay that dies leaves no door behind that the session still routes to.
			if (this.stopped) return;
			this.stop();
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

	/** Closes the relay's stdin (it removes the socket and exits), aborts every open door call, and removes the links. */
	stop(): void {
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
			fs.rmSync(this.o.places.markers, { recursive: true, force: true });
			fs.rmSync(ownerFile(this.o.places), { force: true });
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
		let m: { ready?: boolean; id?: unknown; gone?: boolean; run?: unknown; pid?: unknown; cwd?: unknown; argv?: unknown };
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
		const req: DoorRequest = { id: m.id, run: m.run, pid: m.pid, cwd, argv: argv as string[] };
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
	private send(id: number, type: "o" | "e" | "l", text: string): void {
		const bytes = Buffer.from(text, "utf8");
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
		let v: DoorVerdict;
		try {
			v = doorVerdict(req, ctx);
		} catch (e) {
			return this.refuse(req, `pi-guard: ${name}: the door could not check this call (${e instanceof Error ? e.message : String(e)})`, "refused", t0);
		}
		if (v.kind === "refuse") return this.refuse(req, v.why, "refused", t0);
		const card: DoorCard = { door: v.door, key: v.key, program: v.program, argv: v.argv };
		let answer: DoorRecord["answer"] = v.kind === "run" ? "session-before" : "no-ui";
		if (v.kind === "card") {
			try {
				answer = await this.o.hooks.ask(card, req, signal);
			} catch {
				answer = "aborted";
			}
			if (signal.aborted && (answer === "once" || answer === "session")) answer = "aborted";
			this.o.hooks.answered?.(card, answer, req);
			if (answer === "no") return this.refuse(req, `pi-guard: the person refused ${what(card)}; ${name} did not run and is not asked again this session`, "no", t0);
			if (answer === "waiting") return this.refuse(req, WAITING_LINE, "waiting", t0, WAITING_EXIT);
			if (answer === "aborted") return this.refuse(req, `pi-guard: the card about ${what(card)} was closed (stopped); ${name} did not run`, "aborted", t0);
			if (answer === "no-ui") return this.refuse(req, `pi-guard: ${name} runs outside the sandbox only after a person allows it at its door, and no person is present; it did not run`, "no-ui", t0);
		}
		if (signal.aborted) return this.refuse(req, `pi-guard: ${name}: the call ended; nothing ran`, "aborted", t0);
		// Review F8c: answered, so the client stops its wait between frames; the call's end still kills the program (abortRun).
		this.write(`${req.id} s\n`);
		// P2.1: the process-list helper is the only door that runs.
		const r = await (this.o.helper ?? runHelper)(this.workDir, signal);
		// After "s" the client waits for "x" with no timeout of its own: an ended call still sends one.
		if (signal.aborted) return this.refuse(req, `pi-guard: ${name}: the call ended; the process list was stopped`, "aborted", t0);
		// Review 2, finding 3: the view follows the program the host resolves (PGREP is pgrep), not the name as typed.
		const view = r.code === 0 ? await helperView(helperName(req, ctx), req.argv.slice(1), r.stdout, r.pid) : { out: "", err: r.stderr || `pi-guard: the process list failed (exit ${r.code})\n`, code: r.code };
		this.send(req.id, "o", view.out);
		this.send(req.id, "e", view.err);
		this.exit(req.id, view.code);
		this.o.hooks.record?.(req, { program: req.argv[0], args: req.argv.slice(1), answer, exit: view.code, ms: Math.round(performance.now() - t0) });
	}
}

/** What a door card asks about, in the agent's words (V38). */
export function what(card: Pick<DoorCard, "door" | "program" | "argv">): string {
	return card.door === "helper" ? "the process list" : `${card.program} ${card.argv.slice(1).join(" ")}`.trim();
}
