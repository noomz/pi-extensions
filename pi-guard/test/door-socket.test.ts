/** T23 P2.1 Task 4: the door server, the helper card from the socket message, routing (SPEC-boundary I.door, V19, V27, V28, V33, V34, V36, V38). */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";
import { PassThrough } from "node:stream";
import { getAllTools } from "./builtin-tools.ts";
import { DOOR_FIXTURE, type Outcome, RETRY_CORPUS } from "./door-base.gen.ts";
import type { BoxBackend, BoxPolicy, Denial } from "../src/box/types.ts";
import { markOf } from "../src/box/seatbelt.ts";
import { doorPlaces, session8 } from "../src/door/places.ts";
import { type DoorAnswer, type DoorHooks, type DoorRecord, DoorServer, type HelperRun, REFUSED_EXIT, type RelayProc, SHIM_PROGRAMS, WAITING_EXIT, WAITING_LINE } from "../src/door/server.ts";
import type { DoorCtx } from "../src/door/verdict.ts";
import { HELPER_ARGV } from "../src/door/ps.ts";
import { KEY_SETTLE_MS } from "../src/ui.ts";

// A short home: the socket path must fit sun_path (104 bytes); under os.tmpdir() it would not.
const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pgds-"));
afterAll(() => fs.rmSync(top, { recursive: true, force: true }));

const PS_OUT = ["    1     0     1 root     Ss   10-01:02:03 /sbin/launchd", "  501     1   501 me       S       01:02:03 /opt/homebrew/bin/tart run vm1"].join("\n");

/** A relay stand-in: what the server writes to its stdin, and a way to feed its stdout. */
function fakeRelay() {
	const stdin = new PassThrough();
	const stdout = new PassThrough();
	const written: string[] = [];
	let exitFn: (() => void) | undefined;
	stdin.setEncoding("utf8");
	stdin.on("data", (d: string) => written.push(...d.split("\n").filter(Boolean)));
	const proc: RelayProc = { stdin, stdout, kill: () => exitFn?.(), once: (_e, fn) => void (exitFn = fn) };
	const b64 = (s: string) => Buffer.from(s).toString("base64");
	return {
		proc,
		written,
		ready: () => stdout.write('{"ready":true}\n'),
		request: (id: number, run: string, argv: string[], cwd = "/") => stdout.write(`${JSON.stringify({ id, run, pid: 4242, cwd: b64(cwd), argv: argv.map(b64) })}\n`),
		gone: (id: number) => stdout.write(`${JSON.stringify({ id, gone: true })}\n`),
		raw: (s: string) => stdout.write(s),
		frames: (id: number): { x?: number; o?: string; e?: string; l?: string; s?: true }[] =>
			written
				.filter((l) => l.startsWith(`${id} `))
				.map((l) => {
					const [, type, payload] = l.split(" ");
					if (type === "s") return { s: true as const };
					return type === "x" ? { x: Number(payload) } : { [type]: Buffer.from(payload, "base64").toString() };
				}),
	};
}

const settle = () => new Promise((r) => setTimeout(r, 15));
async function until(f: () => boolean, ms = 2000) {
	const end = Date.now() + ms;
	while (!f() && Date.now() < end) await settle();
	if (!f()) throw new Error("timed out");
}

describe("DoorServer with a fake relay", () => {
	const home = path.join(top, "srv");
	const places = doorPlaces({ home }, "srv-session");
	const RUN = "toolu_1-0000aaaa";
	const ctxOf = (o: Partial<DoorCtx> = {}): DoorCtx => ({
		env: { root: path.join(home, "proj"), home, cdpath: false },
		boundary: { folders: [] },
		rules: [],
		marked: false,
		answers: new Map(),
		refused: new Set(),
		inflight: new Set([RUN]),
		resolve: (p) => ({ ps: "/bin/ps", pgrep: "/usr/bin/pgrep" })[p],
		exists: () => false,
		...o,
	});
	async function serve(hooks: Partial<DoorHooks>, o: { ctx?: Partial<DoorCtx> } = {}) {
		const relay = fakeRelay();
		const helperCalls: AbortSignal[] = [];
		const records: DoorRecord[] = [];
		const server = new DoorServer({
			binary: "/bin/echo",
			places,
			spawnRelay: () => relay.proc,
			helper: async (_cwd, signal): Promise<HelperRun> => (helperCalls.push(signal), { stdout: PS_OUT, stderr: "", code: 0, pid: 999 }),
			hooks: { ctx: () => ctxOf(o.ctx), ask: async () => "no-ui", record: (_r, rec) => void records.push(rec), ...hooks },
		});
		const started = server.start();
		relay.ready();
		expect(await started).toBe(true);
		return { relay, server, helperCalls, records };
	}

	test("start makes the session's links to the client, the socket folder and the control file", async () => {
		const { server } = await serve({});
		expect(fs.readlinkSync(path.join(places.shims, "ps"))).toBe("/bin/echo");
		expect(fs.readlinkSync(path.join(places.shims, "pgrep"))).toBe("/bin/echo");
		expect(fs.statSync(path.dirname(places.socket)).mode & 0o777).toBe(0o700);
		expect(fs.existsSync(places.control)).toBe(true);
		server.stop();
		expect(fs.existsSync(places.shims)).toBe(false);
	});
	test("review P2.2 F13, F15: the choke point reads live: no person present refuses an answer given before; a mark since the verdict asks", async () => {
		const answers = new Map([["helper", "session" as const]]);
		const asked: string[] = [];
		const a = await serve({ ask: async (card) => (asked.push(card.door), "once"), live: () => ({ hasUI: true, marked: true }) }, { ctx: { answers, marked: false } });
		a.relay.request(1, RUN, ["ps"]);
		await until(() => a.relay.frames(1).some((f) => f.x !== undefined));
		expect(asked).toEqual(["helper"]);
		a.server.stop();
		const b = await serve({ ask: async () => (asked.push("b"), "once"), live: () => ({ hasUI: false, marked: false }) }, { ctx: { answers } });
		b.relay.request(1, RUN, ["ps"]);
		await until(() => b.relay.frames(1).some((f) => f.x !== undefined));
		expect(b.relay.frames(1).at(-1)).toEqual({ x: REFUSED_EXIT });
		expect(b.relay.frames(1)[0].e).toContain("no person is present");
		expect(b.helperCalls.length).toBe(0);
		const c = await serve({ live: () => undefined }, { ctx: { answers } });
		c.relay.request(1, RUN, ["ps"]);
		await until(() => c.relay.frames(1).some((f) => f.x !== undefined));
		expect(c.relay.frames(1).at(-1)).toEqual({ x: REFUSED_EXIT });
		expect(asked).toEqual(["helper"]);
		b.server.stop();
		c.server.stop();
	});
	test("a helper card: Once runs the fixed command and the filtered rows reach the client (V19)", async () => {
		const asked: string[][] = [];
		const { relay, server, helperCalls, records } = await serve({ ask: async (card) => (asked.push([card.door, card.program, ...card.argv]), "once") });
		relay.request(1, RUN, ["pgrep", "-l", "tart"]);
		await until(() => relay.frames(1).some((f) => f.x !== undefined));
		expect(asked).toEqual([["helper", HELPER_ARGV[0], "pgrep", "-l", "tart"]]);
		expect(helperCalls.length).toBe(1);
		expect(relay.frames(1)).toEqual([{ s: true }, { o: "501 tart\n" }, { x: 0 }]);
		expect(records[0]).toMatchObject({ program: "pgrep", args: ["-l", "tart"], answer: "once", exit: 0 });
		server.stop();
	});
	test("review 2, finding 3: PGREP (resolved to pgrep) gets the pgrep view, not the ps table", async () => {
		const { relay, server } = await serve({ ask: async () => "once" }, { ctx: { resolve: (p) => ({ PGREP: "/usr/bin/pgrep", ps: "/bin/ps" })[p] } });
		relay.request(1, RUN, ["PGREP", "-l", "tart"]);
		await until(() => relay.frames(1).some((f) => f.x !== undefined));
		expect(relay.frames(1)).toEqual([{ s: true }, { o: "501 tart\n" }, { x: 0 }]);
		server.stop();
	});
	test("review F8c: the started frame goes out once the call is answered (or answered before), before the program starts; never on a refusal or a wait", async () => {
		const cases: { ask?: DoorAnswer; answers?: Map<string, "once" | "session"> }[] = [{ ask: "once" }, { ask: "session" }, { answers: new Map([["helper", "session"]]) }];
		for (const o of cases) {
			const relay = fakeRelay();
			let atStart: unknown[] = [];
			const server = new DoorServer({
				binary: "/bin/echo",
				places,
				spawnRelay: () => relay.proc,
				helper: async () => {
					atStart = relay.frames(1);
					await new Promise((r) => setTimeout(r, 50));
					return { stdout: PS_OUT, stderr: "", code: 0 };
				},
				hooks: { ctx: () => ctxOf(o.answers ? { answers: o.answers } : {}), ask: async (): Promise<DoorAnswer> => o.ask ?? "no" },
			});
			const started = server.start();
			relay.ready();
			await started;
			relay.request(1, RUN, ["pgrep", "tart"]);
			await until(() => relay.frames(1).some((f) => f.x !== undefined));
			await settle();
			expect(atStart).toEqual([{ s: true }]);
			expect(relay.frames(1)).toEqual([{ s: true }, { o: "501\n" }, { x: 0 }]);
			server.stop();
		}
		for (const answer of ["no", "waiting", "aborted", "no-ui"] as DoorAnswer[]) {
			const { relay, server } = await serve({ ask: async () => answer });
			relay.request(1, RUN, ["ps"]);
			await until(() => relay.frames(1).some((f) => f.x !== undefined));
			expect([answer, relay.frames(1).some((f) => f.s)]).toEqual([answer, false]);
			server.stop();
		}
	});
	test("review F8c: a call that ends after the started frame still gets its exit frame (the client no longer times out)", async () => {
		const relay = fakeRelay();
		const records: DoorRecord[] = [];
		const server = new DoorServer({
			binary: "/bin/echo",
			places,
			spawnRelay: () => relay.proc,
			helper: (_cwd, signal) => new Promise<HelperRun>((resolve) => signal.addEventListener("abort", () => resolve({ stdout: "", stderr: "", code: 137 }), { once: true })),
			hooks: { ctx: () => ctxOf(), ask: async () => "once", record: (_r, rec) => void records.push(rec) },
		});
		const started = server.start();
		relay.ready();
		await started;
		relay.request(1, RUN, ["ps"]);
		await until(() => relay.frames(1).some((f) => f.s));
		server.abortRun(RUN);
		await until(() => relay.frames(1).some((f) => f.x !== undefined));
		expect(relay.frames(1).at(-1)).toEqual({ x: REFUSED_EXIT });
		expect(relay.frames(1).find((f) => f.e)?.e).toContain("the call ended");
		expect(records.at(-1)).toMatchObject({ answer: "aborted", exit: REFUSED_EXIT });
		server.stop();
	});
	test("No refuses with a V38 line; the session's refusal means the next helper call is refused with no card (V33)", async () => {
		const refused = new Set<string>();
		let asks = 0;
		const relay = fakeRelay();
		const server = new DoorServer({
			binary: "/bin/echo",
			places,
			spawnRelay: () => relay.proc,
			helper: async () => ({ stdout: PS_OUT, stderr: "", code: 0 }),
			hooks: { ctx: () => ctxOf({ refused }), ask: async () => (asks++, "no"), answered: (card, a) => void (a === "no" && refused.add(card.key)) },
		});
		const started = server.start();
		relay.ready();
		await started;
		relay.request(1, RUN, ["ps", "aux"]);
		await until(() => relay.frames(1).some((f) => f.x !== undefined));
		expect(relay.frames(1)).toEqual([{ e: "pi-guard: the person refused the process list; ps did not run and is not asked again this session\n" }, { x: REFUSED_EXIT }]);
		relay.request(2, RUN, ["pgrep", "tart"]);
		await until(() => relay.frames(2).some((f) => f.x !== undefined));
		expect(asks).toBe(1);
		expect(relay.frames(2)[0].e).toContain("not asked again");
		server.stop();
	});
	test("a card that times out: the client gets the waiting line and exit 75, not a refusal (V28)", async () => {
		const { relay, server, helperCalls } = await serve({ ask: async () => "waiting" });
		relay.request(1, RUN, ["ps"]);
		await until(() => relay.frames(1).some((f) => f.x !== undefined));
		expect(relay.frames(1)).toEqual([{ e: `${WAITING_LINE}\n` }, { x: WAITING_EXIT }]);
		expect(helperCalls.length).toBe(0);
		server.stop();
	});
	test("the caller hangs up while its card is open: the card's signal aborts, nothing runs, nothing is granted", async () => {
		let signalOf: AbortSignal | undefined;
		const { relay, server, helperCalls, records } = await serve({
			ask: (_c, _r, signal) =>
				new Promise<DoorAnswer>((resolve) => {
					signalOf = signal;
					signal.addEventListener("abort", () => resolve("once"));
				}),
		});
		relay.request(1, RUN, ["ps"]);
		await until(() => signalOf !== undefined);
		relay.gone(1);
		await until(() => records.length === 1);
		expect(signalOf?.aborted).toBe(true);
		expect(helperCalls.length).toBe(0);
		expect(records[0].answer).toBe("aborted");
		server.stop();
	});
	test("no UI: refused with a line naming the door program and that a person is needed (V38)", async () => {
		const { relay, server } = await serve({});
		relay.request(1, RUN, ["ps", "-ef"]);
		await until(() => relay.frames(1).some((f) => f.x !== undefined));
		expect(relay.frames(1)[0].e).toBe("pi-guard: ps runs outside the sandbox only after a person allows it at its door, and no person is present; it did not run\n");
		server.stop();
	});
	test("a run not in flight, and a stale session (no ctx): refused, no card", async () => {
		let asks = 0;
		const { relay, server } = await serve({ ask: async () => (asks++, "once") });
		relay.request(1, "toolu_9-ffffffff", ["ps"]);
		await until(() => relay.frames(1).some((f) => f.x !== undefined));
		expect(relay.frames(1)[0].e).toContain("only for calls of this session");
		server.stop();
		const stale = await serve({ ctx: () => undefined, ask: async () => (asks++, "once") });
		stale.relay.request(1, RUN, ["ps"]);
		await until(() => stale.relay.frames(1).some((f) => f.x !== undefined));
		expect(stale.relay.frames(1)[0].e).toContain("door is closed");
		expect(asks).toBe(0);
		stale.server.stop();
	});
	test("review 2, finding 5: a request whose argv or cwd holds a NUL byte is a bad request", async () => {
		const { relay, server } = await serve({ ask: async () => "once" });
		relay.request(1, RUN, ["ps", "/Users/u/.zshrc\0.txt"]);
		relay.request(2, RUN, ["ps"], "/tmp\0x");
		await until(() => [1, 2].every((id) => relay.frames(id).some((f) => f.x !== undefined)));
		expect(relay.frames(1)).toEqual([{ e: "pi-guard: bad door request\n" }, { x: REFUSED_EXIT }]);
		expect(relay.frames(2)).toEqual([{ e: "pi-guard: bad door request\n" }, { x: REFUSED_EXIT }]);
		server.stop();
	});
	test("a malformed request line is refused", async () => {
		const { relay, server } = await serve({});
		relay.raw('{"id":7,"run":"x","pid":1,"cwd":"!!","argv":["cHM="]}\n');
		await until(() => relay.frames(7).some((f) => f.x !== undefined));
		expect(relay.frames(7)).toEqual([{ e: "pi-guard: bad door request\n" }, { x: REFUSED_EXIT }]);
		server.stop();
	});
});

// ---- The extension: routing, the card from the socket message, the queue, the view (fake Seatbelt, fake relay). ----

type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;
const home = path.join(top, "ext");
const root = path.join(home, "proj");
fs.mkdirSync(root, { recursive: true });
fs.writeFileSync(path.join(root, "a.txt"), "a\n");
Bun.spawnSync(["git", "init", "-q", "."], { cwd: root });
const vol = path.join(top, "vol");
fs.mkdirSync(path.join(vol, "w/tmp"), { recursive: true });
fs.mkdirSync(path.join(vol, "w/cache"), { recursive: true });
fs.mkdirSync(path.join(vol, "bin"), { recursive: true });
const scratch = { mount: vol, dev: fs.statSync(vol).dev, writable: path.join(vol, "w"), tmp: path.join(vol, "w/tmp"), cache: path.join(vol, "w/cache"), bin: path.join(vol, "bin") };

/** One createGuard per backend name and door option. */
function harness(o: { name: "seatbelt" | "bwrap"; spawnFails?: boolean; doorOff?: boolean; build?: "ok" | "fail"; readyMs?: number[]; scratchFail?: boolean; resetInWrap?: boolean; penv?: NodeJS.ProcessEnv; watch?: boolean }) {
	/** P2.4: the kernel records the fake watch returns for a run, by the run's mark. */
	let records: (mark: string) => Denial[] = () => [];
	let lastRunId = "";
	const inputs = new Map<string, { command: string }>();
	/** P2.3: the env each door program got. */
	const envs: (Record<string, string> | undefined)[] = [];
	/** P2.2: the built-in door programs the fake host ran. */
	const ran: { program: string; args: string[]; cwd: string }[] = [];
	const handlers = new Map<string, Handler>();
	const commands = new Map<string, { handler: (args: string, ctx: unknown) => Promise<void> }>();
	const entries: { type: "custom"; customType: string; data: unknown }[] = [];
	let relay = fakeRelay();
	const wrapped: { runId: string; door?: BoxPolicy["door"]; sockets?: string[] }[] = [];
	let clock = 0;
	const held = new Set<() => void>();
	const defer = (fn: () => void) => {
		const run = () => (held.delete(run), fn());
		held.add(run);
		return () => void held.delete(run);
	};
	const backend: BoxBackend = {
		name: o.name,
		available: () => true,
		wrap: (command, _cwd, policy, w) => {
			wrapped.push({ runId: w.runId, door: policy.door, sockets: policy.sockets });
			lastRunId = w.runId;
			// A session that starts again while this run's box is being set up (finding 12c).
			if (o.resetInWrap) {
				o.resetInWrap = false;
				void handlers.get("session_start")?.({}, mkCtx());
			}
			return { command: `FAKEBOX ${command}`, cleanup: () => {}, mode: "in-place" };
		},
		walls: () => [],
		selfTest: async () => ({ ok: true, detail: "fake" }),
		...(o.watch
			? {
					watch: async () => {
						const mark = markOf(lastRunId);
						return { stop() {}, collect: async () => records(mark) };
					},
				}
			: {}),
	};
	const pi = {
		on: (name: string, h: Handler) => void handlers.set(name, h),
		registerCommand: (name: string, c: never) => void commands.set(name, c),
		registerToolRenderer: () => {},
		getAllTools,
		exec: async () => ({ code: 1, stdout: "", stderr: "" }),
		appendEntry: (customType: string, data: unknown) => void entries.push({ type: "custom", customType, data }),
	};
	const theme = { fg: (_c: string, s: string) => s, bold: (s: string) => s, bg: (_c: string, s: string) => s, inverse: (s: string) => s };
	let open = 0;
	let maxOpen = 0;
	/** keys, "hold" (never answered), or a promise of keys (answered when it resolves; Codex P2.4 review tests). */
	const mkCtx = (keys: string[] | "hold" | Promise<string[]> = ["y"], hasUI = true) => {
		const notes: string[] = [];
		const rendered: string[][] = [];
		return {
			notes,
			rendered,
			cwd: root,
			hasUI,
			mode: "tui",
			isProjectTrusted: () => true,
			sessionManager: { getBranch: () => entries, getSessionId: () => "door-ext-session" },
			modelRegistry: { findOfType: () => undefined },
			signal: undefined,
			ui: {
				theme,
				notify: (m: string) => void notes.push(m),
				setStatus: () => {},
				input: async () => undefined,
				select: async () => undefined,
				confirm: async () => false,
				custom: (factory: (tui: unknown, theme: unknown, kb: unknown, done: (r: unknown) => void) => { render(w: number): string[]; handleInput(d: string): void }) =>
					new Promise((resolve) => {
						open++;
						maxOpen = Math.max(maxOpen, open);
						const done = (r: unknown) => (open--, resolve(r));
						const comp = factory({ requestRender: () => {} }, theme, {}, done);
						rendered.push(comp.render(80));
						if (keys === "hold") return;
						void Promise.resolve(keys).then((ks) => setTimeout(() => {
							clock += 1000;
							for (const k of ks) {
								comp.handleInput(k);
								clock += KEY_SETTLE_MS;
								for (const run of [...held]) run();
							}
						}, 5));
					}),
			},
		};
	};
	let created = false;
	const create = async () => {
		if (created) return;
		created = true;
		const mod = await import("../extensions/guard.ts");
		mod.createGuard(pi as never, {
			home,
			now: () => clock,
			defer,
			box: backend,
			scratch: async () => {
				if (o.scratchFail) throw new Error("no volume");
				return scratch;
			},
			cardTimeoutMs: 200,
			door: {
				...(o.penv ? { penv: o.penv } : {}),
				off: o.doorOff,
				build: async () => (o.build === "fail" ? { ok: false, why: "no C compiler: xcode-select --install" } : { ok: true, path: "/bin/echo", hash: "fakehash" }),
				spawnRelay: () => {
					const mine = fakeRelay();
					relay = mine;
					setTimeout(() => mine.ready(), o.readyMs?.shift() ?? 1);
					return mine.proc;
				},
				helper: async () => ({ stdout: PS_OUT, stderr: "", code: 0, pid: 999 }),
				program: async (program: string, args: string[], cwd: string, _s: AbortSignal, out: (t: "o" | "e", c: Buffer) => void, onStart: () => void, env?: Record<string, string>) => {
					envs.push(env);
					if (o.spawnFails) {
						out("e", Buffer.from("spawn failed\n"));
						return 126;
					}
					onStart();
					ran.push({ program, args, cwd });
					out("o", Buffer.from(`ran ${path.basename(program)}\n`));
					return 0;
				},
			},
		});
	};
	const start = async (ctx = mkCtx(), keepEntries = false) => {
		await create();
		if (!keepEntries) entries.length = 0;
		fs.mkdirSync(path.join(home, ".pi", "agent"), { recursive: true });
		fs.writeFileSync(path.join(home, ".pi", "agent", "pi-guard.json"), JSON.stringify({ sandbox: "on" }));
		await handlers.get("session_start")?.({}, ctx);
		return ctx;
	};
	const call = (command: string, id: string, ctx = mkCtx()) => {
		const input = { command };
		inputs.set(id, input);
		return handlers.get("tool_call")?.({ toolName: "bash", toolCallId: id, input }, ctx) as Promise<{ block?: boolean; reason?: string } | undefined>;
	};
	/** P2.4: the call's tool_result with output text and exit code; the text the agent reads. */
	const result = async (id: string, text: string, exit: number, ctx = mkCtx()) => {
		const input = inputs.get(id) ?? { command: "" };
		const r = (await handlers.get("tool_result")?.({ toolName: "bash", toolCallId: id, input, content: [{ type: "text", text: exit ? `${text}\n\nCommand exited with code ${exit}` : text }], structuredContent: { output: text, exit_code: exit }, isError: exit !== 0 }, ctx)) as { content?: { text: string }[] } | undefined;
		return r?.content?.map((b) => b.text).join("") ?? "";
	};
	const view = async (ctx = mkCtx()) => {
		await commands.get("guard")?.handler("boundary", ctx);
		return ctx.notes.join("\n");
	};
	const command = async (args: string, ctx = mkCtx()) => {
		await commands.get("guard")?.handler(args, ctx);
		return ctx.notes.join("\n");
	};
	return { setRecords: (f: (mark: string) => Denial[]) => void (records = f), result, command, ran, envs, handlers, commands, entries, wrapped, mkCtx, start, call, view, relay: () => relay, maxOpen: () => maxOpen, resetInWrap: () => void (o.resetInWrap = true), shutdown: () => handlers.get("session_shutdown")?.({}, mkCtx()) };
}

describe("the extension with doors (fake Seatbelt, fake relay)", () => {
	const h = harness({ name: "seatbelt" });
	beforeAll(async () => {
		await h.start();
	});
	afterAll(() => h.shutdown());

	const ready = async () => {
		for (let i = 0; i < 100; i++) {
			if ((await h.view()).includes("doors: process list (helper)") && !(await h.view()).includes("starting")) return;
			await settle();
		}
		throw new Error("doors not ready");
	};

	test("the view and the prompt name the door once ready (V36)", async () => {
		await ready();
		const v = await h.view();
		expect(v).toContain("doors: process list (helper)");
		const guidelines: string[] = [];
		await h.handlers.get("before_agent_start")?.({ systemPromptOptions: { promptGuidelines: guidelines } }, h.mkCtx());
		expect(guidelines.join("\n")).toContain("guard-door <program> <args>");
	});
	test("ps aux | grep tart routes box with the door in its policy (V34); the helper card from the socket message runs the helper", async () => {
		await ready();
		const ctx = h.mkCtx(["y"]);
		const r = await h.call("ps aux | grep tart", "d1", ctx);
		expect(r).toBeUndefined();
		const w = h.wrapped.at(-1);
		expect(w?.door?.socket).toMatch(new RegExp(`/s/${session8("door-ext-session")}-[0-9a-f]{8}\\.sock$`));
		const relay = h.relay();
		relay.request(1, w?.runId as string, ["ps", "aux"]);
		await until(() => relay.frames(1).some((f) => f.x !== undefined));
		expect(relay.frames(1).at(-1)).toEqual({ x: 0 });
		expect(relay.frames(1).find((f) => f.o)?.o).toContain("tart run vm1");
		expect(ctx.rendered.length).toBe(1);
		expect(ctx.rendered[0].join(" ")).toContain("pi-guard lists every process on this machine");
		const cards = h.entries.map((e) => e.data as { type?: string; toolCallId?: string; cards?: { kind?: string; answer: string }[] }).filter((d) => d.type === "wall-card" && d.toolCallId === "d1");
		expect(cards.flatMap((c) => c.cards ?? [])).toEqual([expect.objectContaining({ kind: "helper", answer: "once" })]);
		const door = h.entries.map((e) => e.data as { type?: string; toolCallId?: string }).filter((d) => d.type === "door" && d.toolCallId === "d1");
		expect(door.length).toBe(1);
	});
	test("two door calls from one batch: the cards queue, never two open", async () => {
		await ready();
		const ctx = h.mkCtx(["y"]);
		await h.call("ps -ef", "d2", ctx);
		const a = h.wrapped.at(-1)?.runId as string;
		await h.call("pgrep tart", "d3", ctx);
		const b = h.wrapped.at(-1)?.runId as string;
		const relay = h.relay();
		relay.request(11, a, ["ps", "-ef"]);
		relay.request(12, b, ["pgrep", "tart"]);
		await until(() => [11, 12].every((id) => relay.frames(id).some((f) => f.x !== undefined)));
		expect(h.maxOpen()).toBe(1);
		expect(ctx.rendered.length).toBe(2);
	});
	test("a door call naming a run whose call ended is refused, with no card", async () => {
		await ready();
		const ctx = h.mkCtx(["y"]);
		await h.call("ps", "d4", ctx);
		const id = h.wrapped.at(-1)?.runId as string;
		await h.handlers.get("tool_execution_end")?.({ toolCallId: "d4", toolName: "bash" }, ctx);
		const relay = h.relay();
		relay.request(21, id, ["ps"]);
		await until(() => relay.frames(21).some((f) => f.x !== undefined));
		expect(relay.frames(21)[0].e).toContain("only for calls of this session");
		expect(ctx.rendered.length).toBe(0);
	});
	test("a card that times out leaves the call waiting (exit 75), and the next call asks again", async () => {
		await ready();
		const ctx = h.mkCtx("hold");
		await h.call("ps", "d5", ctx);
		const id = h.wrapped.at(-1)?.runId as string;
		const relay = h.relay();
		relay.request(31, id, ["ps"]);
		await until(() => relay.frames(31).some((f) => f.x !== undefined), 3000);
		expect(relay.frames(31)).toEqual([{ e: `${WAITING_LINE}\n` }, { x: WAITING_EXIT }]);
		relay.request(32, id, ["ps"]);
		await until(() => relay.frames(32).some((f) => f.x !== undefined), 3000);
		expect(ctx.rendered.length).toBe(2);
	});
	test("session_shutdown stops the door: no route through it any more", async () => {
		await ready();
		await h.shutdown();
		const relay = h.relay();
		expect(relay.proc.stdin.writableEnded).toBe(true);
	});
});

describe("review 2, finding 6 (V33): queued door cards", () => {
	const h = harness({ name: "seatbelt" });
	afterAll(() => h.shutdown());
	const ready = async () => {
		for (let i = 0; i < 100; i++) {
			const v = await h.view();
			if (v.includes("doors: process list (helper)") && !v.includes("starting")) return;
			await settle();
		}
		throw new Error("doors not ready");
	};
	test("setup", async () => {
		await h.start();
	});
	test("review 2, finding 6 (V33): a card queued behind one answered No is not shown; its call is refused", async () => {
		await ready();
		const ctx = h.mkCtx(["n"]);
		await h.call("ps -ef", "d6", ctx);
		const a = h.wrapped.at(-1)?.runId as string;
		await h.call("pgrep tart", "d7", ctx);
		const b = h.wrapped.at(-1)?.runId as string;
		const relay = h.relay();
		relay.request(61, a, ["ps", "-ef"]);
		relay.request(62, b, ["pgrep", "tart"]);
		await until(() => [61, 62].every((id) => relay.frames(id).some((f) => f.x !== undefined)));
		expect(ctx.rendered.length).toBe(1);
		expect(relay.frames(61)[0].e).toContain("the person refused the process list");
		expect(relay.frames(62)[0].e).toContain("refused");
		expect(relay.frames(62).at(-1)).toEqual({ x: REFUSED_EXIT });
	});
});

describe("review 2, finding 4: a second start of the same session", () => {
	test("an earlier start whose relay gets ready late stops without removing the live start's links, socket or markers", async () => {
		const h = harness({ name: "seatbelt", readyMs: [150] });
		await h.start();
		await settle();
		// The first start's relay is not ready yet; the session starts again (resume, reload) with the same session id.
		await h.start();
		await new Promise((r) => setTimeout(r, 300));
		expect(await h.view()).toContain("doors: process list (helper)");
		await h.call("ps aux", "r1", h.mkCtx(["n"]));
		const door = h.wrapped.at(-1)?.door;
		expect(door).toBeDefined();
		expect(fs.existsSync(path.join(door?.shims as string, "ps"))).toBe(true);
		expect(fs.existsSync(path.dirname(door?.marker as string))).toBe(true);
		await h.shutdown();
	});
});

describe("review 2, finding 12: doors and the box's own start", () => {
	test("(b) no scratch volume: the box is off, so the relay is stopped and the view says why", async () => {
		const h = harness({ name: "seatbelt", scratchFail: true });
		await h.start();
		for (let i = 0; i < 100 && !(await h.view()).includes("doors: off"); i++) await settle();
		expect(await h.view()).toContain("doors: off (the sandbox did not start)");
		expect(h.relay().proc.stdin.writableEnded).toBe(true);
		await h.shutdown();
	});
	test("(c) a run whose box started before the session started again gets no door in the new session", async () => {
		const h = harness({ name: "seatbelt" });
		await h.start();
		const ready = async () => {
			for (let i = 0; i < 100; i++) {
				const v = await h.view();
				if (v.includes("doors: process list (helper)") && !v.includes("starting")) return;
				await settle();
			}
			throw new Error("doors not ready");
		};
		await ready();
		const ctx = h.mkCtx(["y"]);
		const calls = h.wrapped.length;
		h.resetInWrap();
		await h.call("ps aux", "g1", ctx);
		expect(h.wrapped.length).toBe(calls + 1);
		const old = h.wrapped.at(-1)?.runId as string;
		await ready();
		const relay = h.relay();
		relay.request(91, old, ["ps", "aux"]);
		await until(() => relay.frames(91).some((f) => f.x !== undefined));
		expect(relay.frames(91)[0].e).toContain("only for calls of this session");
		expect(ctx.rendered.length).toBe(0);
		await h.shutdown();
	});
});

describe("review 2, finding 7: the relay exits on its own", () => {
	test("DoorServer: onExit fires once, the links go; stop() before an exit never fires it", async () => {
		const home3 = path.join(top, "exit");
		const places3 = doorPlaces({ home: home3 }, "exit-session");
		let exits = 0;
		const mk = () => {
			const relay = fakeRelay();
			const server = new DoorServer({ binary: "/bin/echo", places: places3, spawnRelay: () => relay.proc, onExit: () => void exits++, hooks: { ctx: () => undefined, ask: async () => "no-ui" } });
			return { relay, server };
		};
		const a = mk();
		const started = a.server.start();
		a.relay.ready();
		expect(await started).toBe(true);
		a.relay.proc.kill();
		expect(exits).toBe(1);
		expect(a.server.stopped).toBe(true);
		expect(fs.existsSync(places3.shims)).toBe(false);
		const b = mk();
		const s2 = b.server.start();
		b.relay.ready();
		await s2;
		b.server.stop();
		b.relay.proc.kill();
		expect(exits).toBe(1);
	});
	test("the extension: the view says the door is off and ps keeps the f432068 route", async () => {
		const h = harness({ name: "seatbelt" });
		await h.start();
		for (let i = 0; i < 100 && !((await h.view()).includes("doors: process list (helper)") && !(await h.view()).includes("starting")); i++) await settle();
		expect(await h.view()).toContain("doors: process list (helper)");
		h.relay().proc.kill();
		expect(await h.view()).toContain("doors: off (the door relay exited)");
		const n = h.wrapped.length;
		await h.call("ps aux | grep tart", "x1", h.mkCtx(["n"]));
		expect(h.wrapped.length).toBe(n);
		await h.shutdown();
	});
});

describe("the f432068 route without ready doors", () => {
	test("doors off: ps keeps its host-only route, the view says so", async () => {
		const h = harness({ name: "seatbelt", doorOff: true });
		await h.start();
		await h.call("ps aux | grep tart", "o1", h.mkCtx(["n"]));
		expect(h.wrapped.length).toBe(0);
		// T24 (V36): jobs say why they are off on their own line.
		expect(await h.view()).toMatch(/\njobs: off \([^\n]+\)\nhosts, ports, sockets, machines, doors, tools: none/);
		await h.shutdown();
	});
	test("no compiler: the view says doors: off (no C compiler...), and ps is not boxed", async () => {
		const h = harness({ name: "seatbelt", build: "fail" });
		await h.start();
		for (let i = 0; i < 50 && !(await h.view()).includes("doors: off"); i++) await settle();
		expect(await h.view()).toContain("doors: off (no C compiler: xcode-select --install)");
		await h.call("ps aux", "o2", h.mkCtx(["n"]));
		expect(h.wrapped.length).toBe(0);
		await h.shutdown();
	});
	test("bwrap: no door is built or routed", async () => {
		const h = harness({ name: "bwrap" });
		await h.start();
		await settle();
		// T24 (V36): jobs say why they are off on their own line.
		expect(await h.view()).toMatch(/\njobs: off \([^\n]+\)\nhosts, ports, sockets, machines, doors, tools: none/);
		await h.call("ps aux", "o3", h.mkCtx(["n"]));
		expect(h.wrapped.every((w) => w.door === undefined)).toBe(true);
		await h.shutdown();
	});
});

describe("the call ends while its door card is open (D7)", () => {
	test("abortRun closes the card of that run only; nothing runs, nothing is granted", async () => {
		const home2 = path.join(top, "abort");
		const places2 = doorPlaces({ home: home2 }, "abort-session");
		const relay = fakeRelay();
		const signals = new Map<string, AbortSignal>();
		let helperRuns = 0;
		const ctx = (): DoorCtx => ({ env: { root: home2, home: home2, cdpath: false }, boundary: { folders: [] }, rules: [], marked: false, answers: new Map(), refused: new Set(), inflight: new Set(["run-a", "run-b"]), resolve: () => "/bin/ps", exists: () => false });
		const server = new DoorServer({
			binary: "/bin/echo",
			places: places2,
			spawnRelay: () => relay.proc,
			helper: async () => (helperRuns++, { stdout: PS_OUT, stderr: "", code: 0 }),
			hooks: { ctx, ask: (_c, req, signal) => new Promise<DoorAnswer>((resolve) => (signals.set(req.run, signal), signal.addEventListener("abort", () => resolve("aborted")))) },
		});
		const started = server.start();
		relay.ready();
		await started;
		relay.request(1, "run-a", ["ps"]);
		relay.request(2, "run-b", ["ps"]);
		await until(() => signals.size === 2);
		server.abortRun("run-a");
		await until(() => relay.frames(1).some((f) => f.x !== undefined));
		expect(relay.frames(1)[0].e).toContain("was closed");
		expect(signals.get("run-b")?.aborted).toBe(false);
		expect(helperRuns).toBe(0);
		server.stop();
	});
});

describe("doors ready, but /guard off or the box off: the f432068 route (D5)", () => {
	const h = harness({ name: "seatbelt" });
	afterAll(() => h.shutdown());
	const ready = async () => {
		for (let i = 0; i < 100; i++) {
			const v = await h.view();
			if (v.includes("doors: process list (helper)") && !v.includes("starting")) return;
			await settle();
		}
		throw new Error("doors not ready");
	};
	test("/guard off: ps is not boxed", async () => {
		await h.start();
		await ready();
		await h.commands.get("guard")?.handler("off", h.mkCtx());
		const n = h.wrapped.length;
		await h.call("ps aux | grep tart", "q1", h.mkCtx(["n"]));
		expect(h.wrapped.length).toBe(n);
	});
	test("/guard box off: ps is not boxed", async () => {
		await h.start();
		await ready();
		await h.commands.get("guard")?.handler("box off", h.mkCtx());
		const n = h.wrapped.length;
		await h.call("ps aux | grep tart", "q2", h.mkCtx(["n"]));
		expect(h.wrapped.length).toBe(n);
		// The control: with the box on, the same call is boxed with the door.
		await h.start();
		await ready();
		await h.call("ps aux | grep tart", "q3", h.mkCtx(["n"]));
		expect(h.wrapped.length).toBe(n + 1);
		expect(h.wrapped.at(-1)?.door).toBeDefined();
	});
});

describe("T23 P2.2: ssh and git through built-in doors (fake Seatbelt, fake relay, fake host program)", () => {
	const h = harness({ name: "seatbelt" });
	beforeAll(async () => {
		await h.start();
	});
	afterAll(() => h.shutdown());
	const ready = async () => {
		for (let i = 0; i < 100; i++) {
			const v = await h.view();
			if (v.includes("ssh, git (built-in)") && !v.includes("starting")) return;
			await settle();
		}
		throw new Error("doors not ready");
	};
	/** Starts a bash call (routes box) and sends one door request for its run; resolves its frames once it exits or execs. */
	const door = async (command: string, toolCallId: string, argv: string[], ctx: ReturnType<typeof h.mkCtx>, reqId: number) => {
		const n = h.wrapped.length;
		const r = await h.call(command, toolCallId, ctx);
		expect([command, r, h.wrapped.length]).toEqual([command, undefined, n + 1]);
		const relay = h.relay();
		relay.request(reqId, h.wrapped.at(-1)?.runId as string, argv, root);
		await until(() => relay.frames(reqId).some((f) => f.x !== undefined || f.l !== undefined), 3000);
		await h.handlers.get("tool_execution_end")?.({ toolCallId, toolName: "bash" }, ctx);
		return relay.frames(reqId);
	};

	test("1 (V20, V36): ssh omarchy-ts uname -a routes box; one card; the machine for the session; a second ssh omarchy-ts uptime asks nothing", async () => {
		await ready();
		const c1 = h.mkCtx(["w"]);
		const f1 = await door("ssh omarchy-ts uname -a", "m1", ["ssh", "omarchy-ts", "uname", "-a"], c1, 101);
		expect(f1.at(-1)).toEqual({ x: 0 });
		expect(c1.rendered.length).toBe(1);
		expect(c1.rendered[0].join(" ")).toContain("put omarchy-ts in the task");
		expect(h.ran.at(-1)).toMatchObject({ program: "/usr/bin/ssh", args: ["omarchy-ts", "uname", "-a"] });
		const c2 = h.mkCtx(["n"]);
		const f2 = await door("ssh omarchy-ts uptime", "m2", ["ssh", "omarchy-ts", "uptime"], c2, 102);
		expect(f2.at(-1)).toEqual({ x: 0 });
		expect(c2.rendered.length).toBe(0);
		expect(await h.view()).toContain("machines: omarchy-ts (session)");
		const c3 = h.mkCtx(["n"]);
		await door("ssh other uptime", "m3", ["ssh", "other", "uptime"], c3, 103);
		expect(c3.rendered.length).toBe(1);
	});
	test("2: a built-in session answer for one exact call: the same argv runs without a card, another argv asks", async () => {
		await ready();
		const c1 = h.mkCtx(["s"]);
		expect((await door("git fetch origin", "f1", ["git", "fetch", "origin"], c1, 111)).at(-1)).toEqual({ x: 0 });
		expect(c1.rendered.length).toBe(1);
		// Review P2.2 F1, F2: host git runs with the door's pins (an empty guard-owned hooks folder among them), in its repo.
		const ran = h.ran.at(-1);
		expect(ran?.cwd).toBe(fs.realpathSync(root));
		expect(ran?.args.slice(-2)).toEqual(["fetch", "origin"]);
		expect(ran?.args).toEqual(expect.arrayContaining(["core.fsmonitor=false", "protocol.ext.allow=never", "credential.helper=", expect.stringMatching(/^core\.hooksPath=.*\/pi-guard\/git\/hooks$/)]));
		const c2 = h.mkCtx(["n"]);
		expect((await door("git fetch origin", "f2", ["git", "fetch", "origin"], c2, 112)).at(-1)).toEqual({ x: 0 });
		expect(c2.rendered.length).toBe(0);
		const c3 = h.mkCtx(["n"]);
		await door("git fetch upstream", "f3", ["git", "fetch", "upstream"], c3, 113);
		expect(c3.rendered.length).toBe(1);
	});
	test("3: git status in the box: the client gets local and execs the host git there, no card", async () => {
		await ready();
		const c = h.mkCtx(["n"]);
		const n = h.ran.length;
		const f = await door("git status", "g1", ["git", "status"], c, 121);
		expect(f).toEqual([{ l: expect.stringMatching(/\/git$/) }]);
		expect(c.rendered.length).toBe(0);
		expect(h.ran.length).toBe(n);
	});
	test("4: a door program beside a network command (git fetch && curl) keeps the legacy route (T25)", async () => {
		await ready();
		const n = h.wrapped.length;
		await h.call("git fetch && curl https://example.com", "l1", h.mkCtx(["n"]));
		expect(h.wrapped.length).toBe(n);
	});
	test("6 (I.keep): /guard keep lists the machine and the exact call; /guard keep <n> on the machine is refused, nothing written", async () => {
		await ready();
		const ctx = h.mkCtx();
		await h.commands.get("guard")?.handler("keep", ctx);
		const list = ctx.notes.join("\n");
		expect(list).toContain("machine omarchy-ts (session)");
		expect(list).toContain("door call git fetch origin (session)");
		const n = list.split("\n").findIndex((l) => l.includes("machine omarchy-ts"));
		const before = fs.existsSync(path.join(home, ".pi", "agent", "pi-guard", "standing.json"));
		const k = h.mkCtx();
		await h.commands.get("guard")?.handler(`keep ${n}`, k);
		expect(k.notes.join("\n")).toContain("not available yet: needs a confirm step typed input cannot pass");
		expect(fs.existsSync(path.join(home, ".pi", "agent", "pi-guard", "standing.json"))).toBe(before);
	});
	test("7 (owner decision 2026-12-20): scp and rsync have no shim; a local rsync that still reaches the door is answered local, no card; scp to a machine keeps aeb7e07's route", async () => {
		expect([...SHIM_PROGRAMS]).toEqual(["ps", "pgrep", "ssh", "git", "herdr"]);
		for (const cmd of [`scp ${root}/a.txt omarchy-ts:/tmp/`, `rsync -a ${root}/ omarchy-ts:/srv/`]) {
			const n = h.wrapped.length;
			await h.call(cmd, `sc-${cmd.length}`, h.mkCtx(["n"]));
			expect([cmd, h.wrapped.length]).toEqual([cmd, n]);
		}
		await ready();
		const c = h.mkCtx(["n"]);
		const f = await door(`rsync -a ${root}/src/ ${root}/build/`, "r1", ["rsync", "-a", `${root}/src/`, `${root}/build/`], c, 131);
		expect(f).toEqual([{ l: expect.stringMatching(/\/rsync$/) }]);
		expect(c.rendered.length).toBe(0);
	});
	test("8 (review F1, Open question 21): git pull and git submodule update keep the f432068 route, never the door", async () => {
		await ready();
		for (const cmd of ["git pull", "git submodule update"]) {
			const n = h.wrapped.length;
			await h.call(cmd, `p-${cmd.length}`, h.mkCtx(["n"]));
			expect([cmd, h.wrapped.length]).toEqual([cmd, n]);
		}
	});
	test("9 (I.boundary, review F14a): session answers are written as door-answer entries", () => {
		const d = h.entries.map((e) => e.data as { type?: string; kind?: string; scope?: string }).filter((x) => x.type === "door-answer");
		expect(d).toEqual(expect.arrayContaining([expect.objectContaining({ kind: "machine", machine: "omarchy-ts", scope: "session" }), expect.objectContaining({ kind: "builtin", argv: ["git", "fetch", "origin"], scope: "session" })]));
	});
});

describe("T23 P2.2 test 9: door answers come back on resume only after replayableDoorAnswer", () => {
	test("a machine and an exact call come back; a hand-edited -o ProxyCommand call and a bad host are dropped; refusals hold", async () => {
		const h = harness({ name: "seatbelt" });
		await h.start();
		const here = fs.realpathSync(root);
		const add = (data: Record<string, unknown>) => h.entries.push({ type: "custom", customType: "pi-guard", data: { type: "door-answer", root: here, at: "", ...data } });
		h.entries.length = 0;
		add({ key: 'machine:omarchy-ts', kind: "machine", machine: "omarchy-ts", scope: "session" });
		add({ key: 'machine:-oProxyCommand=x', kind: "machine", machine: "-oProxyCommand=x", scope: "session" });
		add({ key: crossingKeyOf(["ssh", "omarchy-ts", "uptime"]), kind: "builtin", argv: ["ssh", "omarchy-ts", "uptime"], scope: "session" });
		add({ key: crossingKeyOf(["ssh", "-o", "ProxyCommand=sh -c x", "h", "ls"]), kind: "builtin", argv: ["ssh", "-o", "ProxyCommand=sh -c x", "h", "ls"], scope: "session" });
		add({ key: crossingKeyOf(["git", "fetch", "evil"]), kind: "other", scope: "refused" });
		await h.start(h.mkCtx(), true);
		for (let i = 0; i < 100 && !(await h.view()).includes("machines: omarchy-ts"); i++) await settle();
		const v = await h.view();
		expect(v).toContain("machines: omarchy-ts (session)");
		expect(v).not.toContain("ProxyCommand");
		const k = h.mkCtx();
		await h.commands.get("guard")?.handler("keep", k);
		const list = k.notes.join("\n");
		expect(list).toContain("door call ssh omarchy-ts uptime");
		expect(list).not.toContain("ProxyCommand");
		await h.shutdown();
	});
});

describe("T23 P2.2 test 5: bwrap, and Seatbelt with doors off, route ssh and git push as at f432068", () => {
	for (const o of [{ name: "bwrap" as const }, { name: "seatbelt" as const, doorOff: true }])
		test(`${o.name}${o.doorOff ? ", doors off" : ""}`, async () => {
			const h = harness(o);
			await h.start();
			await settle();
			for (const cmd of ["ssh omarchy-ts uname -a", "git push origin main"]) {
				const n = h.wrapped.length;
				await h.call(cmd, `b-${cmd.length}`, h.mkCtx(["n"]));
				expect([cmd, h.wrapped.length]).toEqual([cmd, n]);
			}
			await h.shutdown();
		});
});

describe("review P2.2 F13 (V17): no UI blocks where aeb7e07 blocked; a resumed answer never grants headless reach", () => {
	test("headless resume: ssh to a resumed machine is blocked at the gate, and a door call from a boxed run is refused, never run", async () => {
		const h = harness({ name: "seatbelt" });
		await h.start();
		const here = fs.realpathSync(root);
		h.entries.length = 0;
		h.entries.push({ type: "custom", customType: "pi-guard", data: { type: "door-answer", root: here, at: "", key: "machine:omarchy-ts", kind: "machine", machine: "omarchy-ts", scope: "session" } });
		h.entries.push({ type: "custom", customType: "pi-guard", data: { type: "door-answer", root: here, at: "", key: crossingKeyOf(["ssh", "omarchy-ts", "uptime"]), kind: "builtin", argv: ["ssh", "omarchy-ts", "uptime"], scope: "session" } });
		const headless = h.mkCtx(["y"], false);
		await h.start(headless, true);
		for (let i = 0; i < 100 && !(await h.view()).includes("git (built-in)"); i++) await settle();
		await settle();
		// aeb7e07: "pi-guard: needs approval and no UI is available"; nothing wrapped.
		for (const cmd of ["ssh omarchy-ts uptime", "ssh omarchy-ts uname -a", "rm -rf build && ssh omarchy-ts uptime"]) {
			const n = h.wrapped.length;
			const r = await h.call(cmd, `hl-${cmd.length}`, h.mkCtx(["y"], false));
			expect([cmd, r?.block, h.wrapped.length]).toEqual([cmd, true, n]);
		}
		// A boxed run's door call to that machine (a script the gate never saw): refused, nothing ran on the host.
		const ran = h.ran.length;
		const r = await h.call("ls", "hl-ls", h.mkCtx(["y"], false));
		expect(r).toBeUndefined();
		const relay = h.relay();
		for (const [i, argv] of [["ssh", "omarchy-ts", "uptime"], ["ssh", "omarchy-ts", "uname", "-a"]].entries()) {
			relay.request(301 + i, h.wrapped.at(-1)?.runId as string, argv, root);
			await until(() => relay.frames(301 + i).some((f) => f.x !== undefined), 3000);
			expect(relay.frames(301 + i).at(-1)).toEqual({ x: REFUSED_EXIT });
			expect(relay.frames(301 + i).map((f) => f.e ?? "").join("")).toContain("no person is present");
		}
		expect(h.ran.length).toBe(ran);
		await h.handlers.get("tool_execution_end")?.({ toolCallId: "hl-ls", toolName: "bash" }, h.mkCtx(["y"], false));
		await h.shutdown();
	});
});

describe("review P2.2 F17 (V21): an exact-call grant only after a verified start", () => {
	const ready = async (h: ReturnType<typeof harness>) => {
		for (let i = 0; i < 100 && !(await h.view()).includes("git (built-in)"); i++) await settle();
	};
	const door = async (h: ReturnType<typeof harness>, command: string, id: string, argv: string[], ctx: ReturnType<ReturnType<typeof harness>["mkCtx"]>, reqId: number) => {
		await h.call(command, id, ctx);
		const relay = h.relay();
		relay.request(reqId, h.wrapped.at(-1)?.runId as string, argv, root);
		await until(() => relay.frames(reqId).some((f) => f.x !== undefined || f.l !== undefined), 3000);
		await h.handlers.get("tool_execution_end")?.({ toolCallId: id, toolName: "bash" }, ctx);
		return relay.frames(reqId);
	};
	test("F17: a session answer whose program never started keeps no grant; the same call asks again", async () => {
		const h = harness({ name: "seatbelt", spawnFails: true });
		await h.start();
		await ready(h);
		const c1 = h.mkCtx(["s"]);
		expect((await door(h, "git fetch origin", "sf1", ["git", "fetch", "origin"], c1, 401)).at(-1)).toEqual({ x: 126 });
		expect(c1.rendered.length).toBe(1);
		expect(h.entries.some((e) => (e.data as { type?: string }).type === "door-answer")).toBe(false);
		const c2 = h.mkCtx(["n"]);
		await door(h, "git fetch origin", "sf2", ["git", "fetch", "origin"], c2, 402);
		expect(c2.rendered.length).toBe(1);
		await h.shutdown();
	});
});

describe("review P2.2 F10: git's checks run again right before host git starts", () => {
	test("a repo whose config gains a key off the allowlist while its card is open: refused, nothing ran; unchanged: runs", async () => {
		const { TraceMonitor } = await import("../src/monitor.ts");
		const fhome = path.join(top, "f10");
		const places = doorPlaces({ home: fhome }, "f10-session");
		const RUN = "toolu_f10-0000aaaa";
		const repo = fs.realpathSync(root);
		for (const changes of [false, true]) {
			let reads = 0;
			const ran: string[][] = [];
			const relay = fakeRelay();
			const env = { root: repo, home: fhome, cdpath: false };
			const server = new DoorServer({
				binary: "/bin/echo",
				places,
				spawnRelay: () => relay.proc,
				program: async (_p, args, _c, _s, out, onStart) => (onStart(), ran.push(args), out("o", Buffer.from("ok\n")), 0),
				hooks: {
					ctx: () => ({
						env,
						boundary: { folders: [{ path: repo, undo: true, from: "start" as const }] },
						rules: [],
						marked: false,
						answers: new Map(),
						refused: new Set(),
						inflight: new Set([RUN]),
						resolve: (p: string) => (path.basename(p) === "git" ? "/usr/bin/git" : undefined),
						exists: (p: string) => fs.existsSync(p),
						machines: new Set<string>(),
						sandboxes: [],
						monitor: new TraceMonitor(env),
						preflight: async () => ({ ok: true as const }),
						gitConfig: async () => ({ entries: reads++ > 0 && changes ? [{ origin: "file:.git/config", key: "core.sshcommand" }] : [], commonDir: path.join(repo, ".git") }),
					}),
					ask: async () => "once",
				},
			});
			const started = server.start();
			relay.ready();
			expect(await started).toBe(true);
			relay.request(1, RUN, ["git", "fetch", "origin"], repo);
			await until(() => relay.frames(1).some((f) => f.x !== undefined));
			if (changes) {
				expect(relay.frames(1).at(-1)).toEqual({ x: REFUSED_EXIT });
				expect(relay.frames(1).map((f) => f.e ?? "").join("")).toContain("core.sshcommand");
				expect(ran).toEqual([]);
			} else {
				expect(relay.frames(1).at(-1)).toEqual({ x: 0 });
				expect(ran.length).toBe(1);
			}
			server.stop();
		}
	});
});

describe("review P2.2 F15 (advisor follow-up): the mark is read again after git's re-check, right before an automatic run", () => {
	test("a session-answered git fetch whose session is marked during the re-check: refused, nothing ran", async () => {
		const { TraceMonitor } = await import("../src/monitor.ts");
		const { builtinVerdict } = await import("../src/door/builtin.ts");
		const fhome = path.join(top, "f15b");
		const places = doorPlaces({ home: fhome }, "f15b-session");
		const RUN = "toolu_f15b-0000aaaa";
		const repo = fs.realpathSync(root);
		const env = { root: repo, home: fhome, cdpath: false };
		const answers = new Map<string, "once" | "session">();
		let reads = 0;
		let marked = false;
		const ctx = () => ({
			env,
			boundary: { folders: [{ path: repo, undo: true, from: "start" as const }] },
			rules: [],
			marked,
			answers,
			refused: new Set<string>(),
			inflight: new Set([RUN]),
			resolve: (p: string) => (path.basename(p) === "git" ? "/usr/bin/git" : undefined),
			exists: (p: string) => fs.existsSync(p),
			machines: new Set<string>(),
			sandboxes: [],
			monitor: new TraceMonitor(env),
			preflight: async () => ({ ok: true as const }),
			// The second read is the re-check right before spawn: a secret is read while it runs.
			gitConfig: async () => (++reads === 2 && (marked = true), { entries: [], commonDir: path.join(repo, ".git") }),
		});
		const call = { run: RUN, pid: 1, cwd: repo, argv: ["git", "fetch", "origin"] };
		const first = await builtinVerdict(call, "git", ctx());
		expect(first.kind).toBe("card");
		answers.set(first.kind === "card" ? first.key : "", "session");
		reads = 0;
		const ran: string[][] = [];
		const asked: string[] = [];
		const relay = fakeRelay();
		const server = new DoorServer({
			binary: "/bin/echo",
			places,
			spawnRelay: () => relay.proc,
			program: async (_p, args, _c, _s, out, onStart) => (onStart(), ran.push(args), out("o", Buffer.from("ok\n")), 0),
			hooks: { ctx, ask: async (card) => (asked.push(card.key), "once"), live: () => ({ hasUI: true, marked }) },
		});
		const started = server.start();
		relay.ready();
		expect(await started).toBe(true);
		relay.request(1, RUN, call.argv, repo);
		await until(() => relay.frames(1).some((f) => f.x !== undefined));
		expect(relay.frames(1).at(-1)).toEqual({ x: REFUSED_EXIT });
		expect(relay.frames(1).map((f) => f.e ?? "").join("")).toContain("run it again");
		expect(ran).toEqual([]);
		expect(asked).toEqual([]);
		server.stop();
	});
});

const crossingKeyOf = (argv: string[]) => `builtin:${JSON.stringify(argv)}`;

describe("T23 P2.3: herdr and other programs through plain doors (fake Seatbelt, fake relay, fake herdr on a fake host PATH)", () => {
	// Never the real herdr: the host PATH is a folder with a fake herdr, and the door program is the harness's fake.
	const fakebin = path.join(top, "fakebin-herdr");
	fs.mkdirSync(fakebin, { recursive: true });
	fs.writeFileSync(path.join(fakebin, "herdr"), "#!/bin/sh\necho fake-herdr\n", { mode: 0o755 });
	const HERDR = fs.realpathSync(path.join(fakebin, "herdr"));
	const PANE = "wC:pJ2";
	const penv = { PATH: `${fakebin}:/usr/bin:/bin`, HOME: home, HERDR_PANE_ID: PANE, HERDR_TAB_ID: "t1", HERDR_SOCKET_PATH: "/tmp/fake-herdr.sock" };
	const h = harness({ name: "seatbelt", penv });
	beforeAll(async () => {
		await h.start();
	});
	afterAll(() => h.shutdown());
	const ready = async () => {
		for (let i = 0; i < 100; i++) {
			const v = await h.view();
			if (v.includes("herdr and other programs") && !v.includes("starting")) return;
			await settle();
		}
		throw new Error("doors not ready");
	};
	const door = async (command: string, toolCallId: string, argv: string[], ctx: ReturnType<typeof h.mkCtx>, reqId: number) => {
		const n = h.wrapped.length;
		const r = await h.call(command, toolCallId, ctx);
		expect([command, r, h.wrapped.length]).toEqual([command, undefined, n + 1]);
		const relay = h.relay();
		relay.request(reqId, h.wrapped.at(-1)?.runId as string, argv, root);
		await until(() => relay.frames(reqId).some((f) => f.x !== undefined), 3000);
		await h.handlers.get("tool_execution_end")?.({ toolCallId, toolName: "bash" }, ctx);
		return relay.frames(reqId);
	};

	test("1: herdr pane layout --pane <pi's pane> routes box; the card shows the expanded argv and the resolved program; Once runs it; the same call asks again", async () => {
		await ready();
		const argv = ["herdr", "pane", "layout", "--pane", PANE];
		const c1 = h.mkCtx(["y"]);
		const f1 = await door('herdr pane layout --pane "$HERDR_PANE_ID"', "h1", argv, c1, 301);
		expect(f1.at(-1)).toEqual({ x: 0 });
		expect(c1.rendered.length).toBe(1);
		const card = c1.rendered[0].join(" ");
		expect(card).toContain(`herdr pane layout --pane ${PANE}`);
		expect(card).toContain(HERDR);
		expect(card).toContain("pi-guard does not know what this program does");
		expect(h.ran.at(-1)).toMatchObject({ program: HERDR, args: ["pane", "layout", "--pane", PANE] });
		const c2 = h.mkCtx(["y"]);
		expect((await door('herdr pane layout --pane "$HERDR_PANE_ID"', "h2", argv, c2, 302)).at(-1)).toEqual({ x: 0 });
		expect(c2.rendered.length).toBe(1);
		const entries = h.entries.filter((e) => (e.data as { type?: string }).type === "wall-card").map((e) => (e.data as { cards: { kind: string }[] }).cards[0].kind);
		expect(entries.filter((k) => k === "door").length).toBeGreaterThanOrEqual(2);
	});
	test("2: herdr pane list, pane read and pane run (read, screen, act) route box and ask at the door", async () => {
		await ready();
		for (const [i, argv] of [["herdr", "pane", "list"], ["herdr", "pane", "read", "p9"], ["herdr", "pane", "run", "p9", "ls"]].entries()) {
			const c = h.mkCtx(["y"]);
			expect((await door(argv.join(" "), `h-2-${i}`, argv, c, 310 + i)).at(-1)).toEqual({ x: 0 });
			expect([argv.join(" "), c.rendered.length]).toEqual([argv.join(" "), 1]);
		}
	});
	test("3 (review F9): send-text into pi's own pane, a missing target and --current are refused with no card; nothing runs", async () => {
		await ready();
		for (const [i, argv] of [["herdr", "pane", "send-text", PANE, "hi"], ["herdr", "pane", "send-keys"], ["herdr", "pane", "run", "--current", "ls"], ["herdr", "agent", "prompt", "a1", "hi"]].entries()) {
			const n = h.ran.length;
			const c = h.mkCtx(["y"]);
			const f = await door(argv.join(" "), `h-3-${i}`, argv, c, 320 + i);
			expect([argv.join(" "), f.at(-1), c.rendered.length, h.ran.length]).toEqual([argv.join(" "), { x: 126 }, 0, n]);
			expect(f.find((x) => x.e)?.e).toContain("pi-guard: herdr");
		}
	});
	test("3 (D8): the herdr door program gets its socket, never pi's pane, and a PATH from the host", async () => {
		await ready();
		const c = h.mkCtx(["y"]);
		await door("herdr pane list", "h-env", ["herdr", "pane", "list"], c, 330);
		expect(h.envs.at(-1)).toEqual({ TERM: "dumb", PATH: `${fakebin}:/usr/bin:/bin`, HOME: home, HERDR_SOCKET_PATH: "/tmp/fake-herdr.sock" });
	});
	test("7: a door call from a script the agent ran asks like any other (Open question 14)", async () => {
		await ready();
		fs.writeFileSync(path.join(root, "run.sh"), "herdr pane list\n");
		const c = h.mkCtx(["y"]);
		expect((await door("bash ./run.sh", "h-7", ["herdr", "pane", "list"], c, 340)).at(-1)).toEqual({ x: 0 });
		expect(c.rendered.length).toBe(1);
	});
	test("8 (I.keep): /guard keep lists the door calls run on a Once; /guard keep <n> on one is refused, nothing written", async () => {
		await ready();
		const ctx = h.mkCtx();
		await h.commands.get("guard")?.handler("keep", ctx);
		const list = ctx.notes.join("\n");
		expect(list).toContain(`door call herdr pane layout --pane ${PANE} (once)`);
		const n = list.split("\n").findIndex((l) => l.includes("door call herdr pane layout"));
		const before = fs.existsSync(path.join(home, ".pi", "agent", "pi-guard", "standing.json"));
		const k = h.mkCtx();
		await h.commands.get("guard")?.handler(`keep ${n}`, k);
		expect(k.notes.join("\n")).toContain("not available yet: needs a confirm step typed input cannot pass");
		expect(fs.existsSync(path.join(home, ".pi", "agent", "pi-guard", "standing.json"))).toBe(before);
	});
	test("V33: a plain call answered No is refused again with no card", async () => {
		await ready();
		const argv = ["herdr", "pane", "get", "p5"];
		const c1 = h.mkCtx(["n"]);
		expect((await door(argv.join(" "), "h-n1", argv, c1, 350)).at(-1)).toEqual({ x: 126 });
		const c2 = h.mkCtx(["y"]);
		const f = await door(argv.join(" "), "h-n2", argv, c2, 351);
		expect([f.at(-1), c2.rendered.length]).toEqual([{ x: 126 }, 0]);
	});
	test("the view and the prompt name the plain doors (V36)", async () => {
		await ready();
		expect(await h.view()).toContain("herdr and other programs (plain: a card for each call)");
	});
});

describe("T23 P2.3 test 2: bwrap, and Seatbelt with doors off, route herdr as at f432068", () => {
	for (const o of [{ name: "bwrap" as const }, { name: "seatbelt" as const, doorOff: true }])
		test(`${o.name}${o.doorOff ? ", doors off" : ""}`, async () => {
			const h = harness(o);
			await h.start();
			await settle();
			for (const cmd of ["herdr pane list", "herdr pane read p1", "herdr pane run p1 ls"]) {
				const n = h.wrapped.length;
				await h.call(cmd, `hb-${cmd.length}`, h.mkCtx(["n"]));
				expect([cmd, h.wrapped.length]).toEqual([cmd, n]);
			}
			await h.shutdown();
		});
});

// ---- T23 P2.4: the socket card (fake Seatbelt with a kernel watch, fake relay). ----

describe("T23 P2.4: a refused connect to a unix socket is a socket card at tool_result (I.door, I.wall, V20, V21, V32, V33, V36)", () => {
	const sock = path.join(top, "s.sock");
	const herdrSock = path.join(home, ".config/herdr/herdr.sock");
	const dockerSock = path.join(home, ".docker/run/docker.sock");
	const rec = (target: string, mark: string, process = "nc"): Denial => ({ process, pid: 7, op: "network-outbound", path: target, time: Date.now(), mark, kernel: true });
	const cardsOf = (h: ReturnType<typeof harness>, id: string) =>
		h.entries.map((e) => e.data as { type?: string; toolCallId?: string; cards?: { key: string; kind?: string; answer: string }[] }).filter((d) => d.type === "wall-card" && d.toolCallId === id).flatMap((d) => d.cards ?? []);
	const ready = async (h: ReturnType<typeof harness>) => {
		for (let i = 0; i < 100; i++) {
			const v = await h.view();
			if (v.includes("doors: process list (helper)") && !v.includes("starting")) return;
			await settle();
		}
		throw new Error("doors not ready");
	};
	/** One boxed run of cat a.txt whose connects the kernel refused (records), answered with keys at its result. */
	async function walled(h: ReturnType<typeof harness>, id: string, targets: string[], keys: string[], o: { process?: string; mark?: string; hasUI?: boolean } = {}) {
		h.setRecords((mark) => targets.map((t) => rec(t, o.mark ?? mark, o.process)));
		expect(await h.call("cat a.txt", id)).toBeUndefined();
		const ctx = h.mkCtx(keys, o.hasUI ?? true);
		const text = await h.result(id, "connect: Operation not permitted", 1, ctx);
		h.setRecords(() => []);
		return { text, ctx };
	}
	const penv = { PATH: "/usr/bin:/bin", HOME: home };

	test("1, 6, 7: one card; This session: the next boxed run's profile allows that one socket, the retry is boxed with no card; the view lists it", async () => {
		const h = harness({ name: "seatbelt", watch: true, penv });
		await h.start();
		await ready(h);
		const { text, ctx } = await walled(h, "s1", [sock], ["s"]);
		expect(ctx.rendered.length).toBe(1);
		const card = ctx.rendered[0].join(" ");
		for (const b of ["This session", "Door per call: nc", "No"]) expect(card).toContain(b);
		expect(card).not.toContain("Once");
		expect(card).toContain("this trusts the whole service behind it");
		expect(text).toContain(`refused a connect to the unix socket ${sock}`);
		expect(text).toContain("for this session");
		expect(cardsOf(h, "s1")).toEqual([expect.objectContaining({ key: `socket:${sock}`, kind: "socket", answer: "session" })]);
		// 7 (review F10b): the network wall was the socket card's: the retry runs in the box with the allow, never the host route.
		const n = h.wrapped.length;
		const retry = h.mkCtx(["n"]);
		expect(await h.call("cat a.txt", "s1b", retry)).toBeUndefined();
		expect(h.wrapped.length).toBe(n + 1);
		expect(h.wrapped.at(-1)?.sockets).toEqual([sock]);
		expect(retry.rendered.length).toBe(0);
		await h.result("s1b", "", 0);
		expect(await h.view()).toContain(`sockets: ${sock} (session)`);
		// 8: written as a session answer entry, never standing.
		expect(h.entries.map((e) => e.data as { type?: string; kind?: string; key?: string; scope?: string }).filter((d) => d.type === "answer" && d.kind === "socket")).toEqual([expect.objectContaining({ key: `socket:${sock}`, scope: "session" })]);
		expect(fs.existsSync(path.join(home, ".pi/agent/pi-guard/standing.json"))).toBe(false);
		await h.shutdown();
	});

	test("V33: No holds for the session: a later wall on the same socket shows no card and is told it stays refused; the retry is boxed again", async () => {
		const h = harness({ name: "seatbelt", watch: true, penv });
		await h.start();
		await ready(h);
		const first = await walled(h, "s2", [sock], ["n"]);
		expect(first.text).toContain("The person refused it");
		const again = await walled(h, "s2b", [sock], ["s"]);
		expect(again.ctx.rendered.length).toBe(0);
		expect(again.text).toContain("refused it earlier in this session");
		expect(cardsOf(h, "s2b")).toEqual([expect.objectContaining({ answer: "refused-before" })]);
		expect(h.wrapped.at(-1)?.sockets).toBeUndefined();
		await h.shutdown();
	});

	test("2: herdr's socket, a docker socket, an ssh-agent folder socket: door per call and No only; a truncated or unresolvable dialer: No only", async () => {
		const agentDir = path.join(top, "agent");
		const h = harness({ name: "seatbelt", watch: true, penv: { ...penv, SSH_AUTH_SOCK: path.join(agentDir, "agent.sock") } });
		await h.start();
		await ready(h);
		for (const [i, target] of [herdrSock, dockerSock, path.join(agentDir, "agent.sock")].entries()) {
			const { ctx } = await walled(h, `s3-${i}`, [target], ["n"]);
			const card = ctx.rendered[0].join(" ");
			expect([target, card.includes("This session"), card.includes("Door per call: nc"), card.includes("No")]).toEqual([target, false, true, true]);
		}
		for (const [i, proc] of ["a-long-dialer-name", "no-such-dialer-x"].entries()) {
			const { ctx } = await walled(h, `s3n-${i}`, [herdrSock.replace("herdr.sock", `h${i}.sock`)], ["n"], { process: proc });
			const card = ctx.rendered[0].join(" ");
			expect([proc, card.includes("This session"), card.includes("Door per call"), card.includes("No")]).toEqual([proc, false, false, true]);
		}
		await h.shutdown();
	});

	test("door per call: no allow; the dialer gets a link to the client, so its next call by name asks at its plain door", async () => {
		const h = harness({ name: "seatbelt", watch: true, penv });
		await h.start();
		await ready(h);
		const { text } = await walled(h, "s4", [herdrSock], ["d"]);
		expect(text).toContain("chose a door for nc");
		// Dialed again by full path (no link catches it): no card; told to call it by name, not "run it again".
		const again = await walled(h, "s4a", [herdrSock], ["d"]);
		expect(again.ctx.rendered.length).toBe(0);
		expect(again.text).toContain("calling nc by name");
		expect(await h.command("keep")).toContain("standing: no, door per call");
		const shim = path.join(h.wrapped.at(-1)?.door?.shims as string, "nc");
		expect(fs.readlinkSync(shim)).toBe("/bin/echo");
		expect(cardsOf(h, "s4")).toEqual([expect.objectContaining({ answer: "door", kind: "socket" })]);
		await h.call("cat a.txt", "s4b", h.mkCtx(["n"]));
		expect(h.wrapped.at(-1)?.sockets).toBeUndefined();
		await h.result("s4b", "", 0);
		expect(await h.view()).toContain(`sockets: ${herdrSock} (door: nc, asked each call)`);
		await h.shutdown();
	});

	test("3 (V32): a record without this run's mark is told, never a card or an allow; the retry keeps the f432068 route", async () => {
		const h = harness({ name: "seatbelt", watch: true, penv });
		await h.start();
		await ready(h);
		const { ctx } = await walled(h, "s5", [sock], ["s"], { mark: "PG-other-run" });
		expect(ctx.rendered.length).toBe(0);
		expect(cardsOf(h, "s5")).toEqual([]);
		const n = h.wrapped.length;
		await h.call("cat a.txt", "s5b", h.mkCtx(["n"]));
		expect(h.wrapped.length).toBe(n);
		await h.shutdown();
	});

	test("5: /guard keep lists a socket answered for the session; /guard keep <n> is refused with the P1.4 line", async () => {
		const h = harness({ name: "seatbelt", watch: true, penv });
		await h.start();
		await ready(h);
		await walled(h, "s6", [sock], ["s"]);
		const list = await h.command("keep");
		expect(list).toContain(`socket ${sock} (session)`);
		expect(await h.command("keep 1")).toContain("not available yet: needs a confirm step typed input cannot pass");
		expect(fs.existsSync(path.join(home, ".pi/agent/pi-guard/standing.json"))).toBe(false);
		await h.shutdown();
	});

	test("8 (review F14a): on resume a socket answer comes back only after it is re-checked; a hand-edited herdr or docker socket answer grants nothing", async () => {
		const h = harness({ name: "seatbelt", watch: true, penv });
		await h.start();
		const here = fs.realpathSync(root);
		h.entries.length = 0;
		for (const p of [sock, herdrSock, dockerSock]) h.entries.push({ type: "custom", customType: "pi-guard", data: { type: "answer", key: `socket:${p}`, kind: "socket", path: p, scope: "session", undo: false, root: here, at: "" } });
		h.entries.push({ type: "custom", customType: "pi-guard", data: { type: "answer", key: `socket:${sock}x`, kind: "socket", path: path.join(top, "other.sock"), scope: "session", undo: false, root: here, at: "" } });
		await h.start(h.mkCtx(), true);
		await ready(h);
		for (let i = 0; i < 50 && !(await h.view()).includes("sockets:"); i++) await settle();
		await h.call("cat a.txt", "s7", h.mkCtx(["n"]));
		expect(h.wrapped.at(-1)?.sockets).toEqual([sock]);
		await h.result("s7", "", 0);
		// Review P2.2 F13: a headless resume gets no socket answer back.
		await h.start(h.mkCtx([], false), true);
		await settle();
		await h.call("cat a.txt", "s7h", h.mkCtx([], false));
		expect(h.wrapped.at(-1)?.sockets).toBeUndefined();
		await h.shutdown();
	});
});

describe("T23 P2.4 review (Codex)", () => {
	const sock = path.join(top, "cx.sock");
	const rec = (target: string, mark: string, process = "nc"): Denial => ({ process, pid: 7, op: "network-outbound", path: target, time: Date.now(), mark, kernel: true });
	const penv = { PATH: "/usr/bin:/bin", HOME: home };
	const ready = async (h: ReturnType<typeof harness>) => {
		for (let i = 0; i < 100; i++) {
			const v = await h.view();
			if (v.includes("doors: process list (helper)") && !v.includes("starting")) return;
			await settle();
		}
		throw new Error("doors not ready");
	};
	test("#2: a socket card left open across a session reset never answers the next session's wall (headless or not)", async () => {
		const h = harness({ name: "seatbelt", watch: true, penv });
		await h.start();
		await ready(h);
		let release: (k: string[]) => void = () => {};
		const later = new Promise<string[]>((r) => (release = r));
		h.setRecords((mark) => [rec(sock, mark)]);
		expect(await h.call("cat a.txt", "c2a")).toBeUndefined();
		const old = h.result("c2a", "connect: Operation not permitted", 1, h.mkCtx(later));
		await settle();
		// The session starts again (a reset) while that card is open; a headless run of the new session walls on the same socket.
		await h.start(h.mkCtx([], false));
		await ready(h).catch(() => undefined);
		h.setRecords((mark) => [rec(sock, mark)]);
		const n = h.wrapped.length;
		const r = await h.call("cat a.txt", "c2b", h.mkCtx([], false));
		const fresh = r === undefined ? h.result("c2b", "connect: Operation not permitted", 1, h.mkCtx([], false)) : Promise.resolve("");
		await settle();
		release(["s"]);
		await old;
		await fresh;
		h.setRecords(() => []);
		await h.call("cat a.txt", "c2c", h.mkCtx([], false));
		expect(h.wrapped.slice(n).every((w) => w.sockets === undefined)).toBe(true);
		await h.shutdown();
	});
	test("#4: a resumed socket answer gives no allow while the doors are off", async () => {
		const h = harness({ name: "seatbelt", watch: true, penv, doorOff: true });
		await h.start();
		const here = fs.realpathSync(root);
		h.entries.length = 0;
		h.entries.push({ type: "custom", customType: "pi-guard", data: { type: "answer", key: `socket:${sock}`, kind: "socket", path: sock, scope: "session", undo: false, root: here, at: "" } });
		await h.start(h.mkCtx(), true);
		for (let i = 0; i < 20; i++) await settle();
		const r = await h.call("cat a.txt", "c4", h.mkCtx(["n"]));
		if (r === undefined) await h.result("c4", "", 0);
		expect(h.wrapped.every((w) => w.sockets === undefined)).toBe(true);
		await h.shutdown();
	});
	test("#5 (V17): a headless retry after a socket wall is no stronger than aeb7e07's (test/fixtures/door-base.json retries)", async () => {
		const base = (JSON.parse(fs.readFileSync(DOOR_FIXTURE, "utf8")) as { retries: { name: string; retry: Outcome }[] }).retries;
		const rank: Record<Outcome, number> = { block: 0, card: 1, box: 2, host: 3 };
		for (const s of RETRY_CORPUS) {
			const want = base.find((b) => b.name === s.name)?.retry;
			expect([s.name, want !== undefined]).toEqual([s.name, true]);
			const h = harness({ name: "seatbelt", watch: true, penv });
			await h.start(h.mkCtx([], s.hasUI));
			await ready(h);
			h.setRecords((mark) => [rec(sock, mark)]);
			const ctx = h.mkCtx([], s.hasUI);
			expect(await h.call(s.cmd, "c5a", ctx)).toBeUndefined();
			await h.result("c5a", s.output, 1, ctx);
			h.setRecords(() => []);
			const n = h.wrapped.length;
			const again = h.mkCtx([], s.hasUI);
			const r = await h.call(s.cmd, "c5b", again);
			const got: Outcome = again.rendered.length ? "card" : r?.block ? "block" : h.wrapped.length > n ? "box" : "host";
			expect([s.name, got, rank[got] <= rank[want as Outcome]]).toEqual([s.name, got, true]);
			await h.shutdown();
		}
	});
	test("#6: two runs waiting on one socket card get the dialer that card showed, and only it gets a link", async () => {
		const h = harness({ name: "seatbelt", watch: true, penv });
		await h.start();
		await ready(h);
		const herdrSock = path.join(home, ".config/herdr/herdr.sock");
		const procs = ["nc", "ls"];
		let n = 0;
		h.setRecords((mark) => [rec(herdrSock, mark, procs[n++ % 2])]);
		let release: (k: string[]) => void = () => {};
		const later = new Promise<string[]>((r) => (release = r));
		expect(await h.call("cat a.txt", "c6a")).toBeUndefined();
		const a = h.result("c6a", "connect: Operation not permitted", 1, h.mkCtx(later));
		await settle();
		expect(await h.call("cat b.txt", "c6b")).toBeUndefined();
		const b = h.result("c6b", "connect: Operation not permitted", 1, h.mkCtx("hold"));
		await settle();
		release(["d"]);
		const texts = await Promise.all([a, b]);
		expect(texts[1]).toContain("door for nc");
		expect(texts[1]).not.toContain("door for ls");
		h.setRecords(() => []);
		const shims = h.wrapped.at(-1)?.door?.shims as string;
		expect(fs.existsSync(path.join(shims, "nc"))).toBe(true);
		expect(fs.existsSync(path.join(shims, "ls"))).toBe(false);
		await h.shutdown();
	});
	test("#7: after a door per call for nc, nc by name routes into the box (its link asks at the door), never the host route", async () => {
		const h = harness({ name: "seatbelt", watch: true, penv });
		await h.start();
		await ready(h);
		const herdrSock = path.join(home, ".config/herdr/herdr.sock");
		h.setRecords((mark) => [rec(herdrSock, mark, "nc")]);
		expect(await h.call("cat a.txt", "c7a")).toBeUndefined();
		expect(await h.result("c7a", "connect: Operation not permitted", 1, h.mkCtx(["d"]))).toContain("door for nc");
		h.setRecords(() => []);
		const n = h.wrapped.length;
		const ctx = h.mkCtx(["n"]);
		const r = await h.call(`nc -U ${herdrSock}`, "c7b", ctx);
		expect([r?.block ?? false, ctx.rendered.length, h.wrapped.length]).toEqual([false, 0, n + 1]);
		await h.result("c7b", "", 0);
		// Called by full path it keeps its route (no link catches it).
		const ctx2 = h.mkCtx(["n"]);
		await h.call(`/usr/bin/nc -U ${herdrSock}`, "c7c", ctx2);
		expect(h.wrapped.length).toBe(n + 1);
		await h.shutdown();
	});
	test("#9 (V32, V38): a run that exits 0 after a refused socket connect still gets the socket card and a line for the agent", async () => {
		const h = harness({ name: "seatbelt", watch: true, penv });
		await h.start();
		await ready(h);
		h.setRecords((mark) => [rec(sock, mark)]);
		expect(await h.call("cat a.txt", "c9")).toBeUndefined();
		const ctx = h.mkCtx(["n"]);
		const text = await h.result("c9", "", 0, ctx);
		h.setRecords(() => []);
		expect(ctx.rendered.length).toBe(1);
		expect(text).toContain(`refused a connect to the unix socket ${sock}`);
		await h.shutdown();
	});
	test("#10: a resumed socket answer is announced once it is restored (the start notice is sent again with it)", async () => {
		const h = harness({ name: "seatbelt", watch: true, penv });
		await h.start();
		const here = fs.realpathSync(root);
		h.entries.length = 0;
		h.entries.push({ type: "custom", customType: "pi-guard", data: { type: "answer", key: `socket:${sock}`, kind: "socket", path: sock, scope: "session", undo: false, root: here, at: "" } });
		const ctx = await h.start(h.mkCtx(), true);
		await ready(h);
		for (let i = 0; i < 50 && !ctx.notes.some((n) => n.includes(sock)); i++) await settle();
		expect(ctx.notes.filter((n) => n.includes("sockets:") && n.includes(sock)).length).toBe(1);
		await h.shutdown();
	});
	//CODEX-NEXT
});

describe("T23 P2.4 test 4: bwrap, and Seatbelt with doors off, keep the f432068 route for a socket wall", () => {
	for (const o of [{ name: "bwrap" as const }, { name: "seatbelt" as const, doorOff: true }])
		test(`${o.name}${o.doorOff ? ", doors off" : ""}: no socket card, no allow`, async () => {
			const h = harness({ ...o, watch: true });
			await h.start();
			await settle();
			const sock = path.join(top, "s4.sock");
			h.setRecords((mark) => [{ process: "nc", pid: 7, op: "network-outbound", path: sock, time: Date.now(), mark, kernel: true }]);
			const r = await h.call("cat a.txt", "f1", h.mkCtx(["n"]));
			if (r === undefined) {
				const ctx = h.mkCtx(["s"]);
				await h.result("f1", "connect: Operation not permitted", 1, ctx);
				expect(ctx.rendered.length).toBe(0);
			}
			h.setRecords(() => []);
			expect(h.wrapped.every((w) => w.sockets === undefined)).toBe(true);
			expect(h.entries.some((e) => (e.data as { kind?: string }).kind === "socket")).toBe(false);
			await h.shutdown();
		});
});
