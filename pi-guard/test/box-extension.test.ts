/**
 * Boxing wired into extensions/guard.ts (Task 6), with stub pi and ctx objects as in extension.test.ts,
 * a fake backend whose wrap returns "FAKEBOX <original>", a real checkpoint store and a temp home.
 */
import { afterAll, beforeAll, describe, expect, spyOn, test } from "bun:test";
import { getAllTools } from "./builtin-tools.ts";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Scratch } from "../src/box/scratch.ts";
import type { BoxBackend, BoxPolicy, Denial, Wall } from "../src/box/types.ts";
import { markOf, RECORD_SETTLE_MS, seatbeltWalls } from "../src/box/seatbelt.ts";
import { CheckpointStore } from "../src/checkpoint/store.ts";
import { KEY_SETTLE_MS } from "../src/ui.ts";
import { logEntries } from "../src/log.ts";
import type { BoundaryShadow } from "../src/boundary.ts";
import { RuleStore } from "../src/store.ts";
import { TraceMonitor } from "../src/monitor.ts";

const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-box-home-")));
const root = path.join(home, "proj");
fs.mkdirSync(root, { recursive: true });
fs.writeFileSync(path.join(root, "a.txt"), "a\n");
// A repo: a run in a folder that is in no repo writes nothing (runRoots).
execFileSync("git", ["init", "-q", "."], { cwd: root });
/** A folder of repos with no git of its own, holding repo r. */
const umb = path.join(home, "umb");
fs.mkdirSync(path.join(umb, "r"), { recursive: true });
fs.writeFileSync(path.join(umb, "r", "x"), "x\n");
execFileSync("git", ["init", "-q", "."], { cwd: path.join(umb, "r") });
const boxDir = path.join(home, ".pi", "agent", "pi-guard", "box");
const configFile = path.join(home, ".pi", "agent", "pi-guard.json");
const homedir = spyOn(os, "homedir").mockReturnValue(home);
afterAll(() => {
	homedir.mockRestore();
	fs.rmSync(home, { recursive: true, force: true });
});

let selfOk = true;
/** The box shell the fake self-test reports; none: the default. */
let selfShell: { path: string; heredoc: boolean } | undefined;
/** When set, wrap returns an overlay run with one upper dir per root, as bwrap does. */
let overlay = false;
const uppers: string[] = [];
const policies: BoxPolicy[] = [];
const fake: BoxBackend = {
	name: "fake",
	available: () => true,
	wrap(command, _cwd, policy, o) {
		policies.push(policy);
		fs.mkdirSync(boxDir, { recursive: true });
		const file = path.join(boxDir, `${o.runId}.sb`);
		fs.writeFileSync(file, "");
		const quoted = `FAKEBOX '${command.replace(/'/g, "'\\''")}'`;
		if (!overlay) return { command: quoted, cleanup: () => fs.rmSync(file, { force: true }), mode: "in-place" };
		const runs = policy.roots.map((r) => ({ root: r, upper: fs.mkdtempSync(path.join(os.tmpdir(), "fake-upper-")), work: fs.mkdtempSync(path.join(os.tmpdir(), "fake-work-")) }));
		uppers.push(...runs.map((r) => r.upper));
		return { command: quoted, cleanup: () => fs.rmSync(file, { force: true }), mode: "overlay", overlay: runs };
	},
	walls(output) {
		const out: Wall[] = [];
		for (const m of output.matchAll(/^.*?: (\S+): Operation not permitted$/gm)) out.push({ kind: "path", path: m[1], op: "write" });
		if (output.includes("Could not resolve host")) out.push({ kind: "network" });
		return out;
	},
	selfTest: async () => ({ ok: selfOk, detail: selfOk ? "fake walls hold" : "fake self-test failed", ...(selfShell ? { shell: selfShell } : {}) }),
};
const store = new CheckpointStore(path.join(home, ".pi", "agent", "pi-guard", "checkpoints"), { home });

type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;
const handlers = new Map<string, Handler>();
const entries: { type: "custom"; customType: string; data: unknown }[] = [];
const commands = new Map<string, { handler: (args: string, ctx: unknown) => Promise<void> }>();
let clock = 0;
const held = new Set<() => void>();
const defer = (fn: () => void) => {
	const run = () => {
		held.delete(run);
		fn();
	};
	held.add(run);
	return () => void held.delete(run);
};
const pi = {
	on: (name: string, h: Handler) => void handlers.set(name, h),
	registerCommand: (name: string, c: never) => void commands.set(name, c),
	registerToolRenderer: () => {},
	getAllTools,
	exec: async () => ({ code: 1, stdout: "", stderr: "" }),
	appendEntry: (customType: string, data: unknown) => void entries.push({ type: "custom", customType, data }),
};
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const theme = { fg: (_c: string, s: string) => s, bold: (s: string) => s, bg: (_c: string, s: string) => s, inverse: (s: string) => s };

interface Comp {
	render(w: number): string[];
	handleInput(d: string): void;
}
type Classify = () => Promise<unknown>;
function mkCtx(o: { keys?: string[]; classify?: Classify; cwd?: string } = {}) {
	const rendered: string[][] = [];
	const notes: { m: string; level?: string }[] = [];
	const status = new Map<string, string | undefined>();
	return {
		rendered,
		notes,
		status,
		cwd: o.cwd ?? root,
		hasUI: true,
		mode: "tui",
		isProjectTrusted: () => true,
		sessionManager: { getBranch: () => entries },
		modelRegistry: { findOfType: () => (o.classify ? {} : undefined), classify: o.classify },
		signal: undefined,
		ui: {
			theme,
			notify: (m: string, level?: string) => void notes.push({ m, level }),
			setStatus: (k: string, v: string | undefined) => void status.set(k, v),
			input: async () => undefined,
			select: async () => undefined,
			confirm: async () => false,
			custom: (factory: (tui: unknown, theme: unknown, kb: unknown, done: (r: unknown) => void) => Comp) =>
				new Promise((resolve) => {
					const tui = { requestRender: () => {} };
					const comp = factory(tui, theme, {}, resolve);
					rendered.push(comp.render(80));
					clock += 1000;
					for (const k of o.keys ?? ["n"]) {
						comp.handleInput(k);
						clock += KEY_SETTLE_MS;
						for (const run of [...held]) run();
					}
				}),
		},
	};
}

/** A fixed whole-second mtime for dir, so a later write can be hidden from the scan's mtime check (writeKeepingMtime). */
const PINNED = new Date("2001-01-01T00:00:00Z");
const pinMtime = (dir: string) => fs.utimesSync(dir, PINNED, PINNED);
/** Writes a secret file and pins its dir's mtime again, as a change the scan's mtime check cannot see: the forget rules decide. */
function writeKeepingMtime(file: string): void {
	fs.writeFileSync(file, "K=v\n");
	pinMtime(path.dirname(file));
}

/** The first card's text, unwrapped. */
const cardText = (ctx: { rendered: string[][] }) => ctx.rendered[0].map((l) => l.trim()).join(" ").replace(/\s+/g, " ");

const PY = "python3 - <<'PY'\nopen('a.txt','w').write('b')\nPY";
type Input = { command: string };
const call = (command: string, id: string) => ({ toolName: "bash", toolCallId: id, input: { command } as Input });
const result = (c: { toolCallId: string; input: Input }, text = "", input = c.input, exit = 0) => ({
	toolName: "bash",
	toolCallId: c.toolCallId,
	input,
	content: [{ type: "text", text: exit ? `${text}\n\nCommand exited with code ${exit}` : text }],
	structuredContent: { output: text, exit_code: exit },
	isError: exit !== 0,
});
type Blocked = { block?: boolean; reason?: string } | undefined;
const toolCall = (c: ReturnType<typeof call>, ctx = mkCtx()) => handlers.get("tool_call")?.(c, ctx) as Promise<Blocked>;
const toolResult = (r: ReturnType<typeof result>, ctx = mkCtx()) =>
	handlers.get("tool_result")?.(r, ctx) as Promise<{ content?: { text: string }[]; structuredContent?: unknown } | undefined>;

/** A fresh session: the branch starts empty. resume keeps it, as pi does on --continue. */
async function start(config: Record<string, unknown> = { sandbox: "on", rules: ["bun test", "npm publish"] }, ctx = mkCtx(), resume = false) {
	if (!resume) entries.length = 0;
	fs.mkdirSync(path.dirname(configFile), { recursive: true });
	fs.writeFileSync(configFile, JSON.stringify(config));
	await handlers.get("session_start")?.({}, ctx);
	return ctx;
}
const logOf = (id: string) => entries.map((e) => e.data as Record<string, unknown>).filter((d) => d.toolCallId === id);
const count = async () => (await store.list(root)).length;

beforeAll(async () => {
	const mod = await import("../extensions/guard.ts");
	mod.createGuard(pi as never, { home, now: () => clock, defer, box: fake, checkpoints: store });
});

describe("boxing", () => {
	test("an unreadable heredoc runs boxed with a checkpoint and no card", async () => {
		await start();
		const before = await count();
		const ctx = mkCtx();
		const c = call(PY, "h1");
		expect(await toolCall(c, ctx)).toBeUndefined();
		expect(ctx.rendered.length).toBe(0);
		expect(c.input.command).toStartWith("FAKEBOX ");
		expect(await count()).toBe(before + 1);
		const log = logOf("h1")[0];
		expect(log.stage).toBe("box");
		expect(log.box).toMatchObject({ backend: "fake", follows: false });
	});

	test("with sandbox unset, today's card", async () => {
		await start({ rules: ["bun test"] });
		const ctx = mkCtx();
		const c = call(PY, "u1");
		expect((await toolCall(c, ctx))?.block).toBe(true);
		expect(ctx.rendered.length).toBe(1);
		expect(c.input.command).toBe(PY);
	});

	test.each(["npm install", "docker exec c sh"])("%s shows a card", async (cmd) => {
		await start();
		const ctx = mkCtx();
		const c = call(cmd, `n-${cmd.length}`);
		await toolCall(c, ctx);
		expect(ctx.rendered.length).toBe(1);
		expect(c.input.command).toBe(cmd);
	});

	test("with no box shell that uses TMPDIR, a heredoc outside a repo gets a card; in a repo it is boxed", async () => {
		selfShell = { path: "/bin/bash", heredoc: false };
		try {
			await start(undefined, mkCtx({ cwd: umb }));
			const ctx = mkCtx({ cwd: umb });
			const c = call(PY, "hd1");
			expect((await toolCall(c, ctx))?.block).toBe(true);
			expect(ctx.rendered.length).toBe(1);
			expect(c.input.command).toBe(PY);
			await start();
			const inRepo = call(PY, "hd2");
			expect(await toolCall(inRepo, mkCtx())).toBeUndefined();
			expect(inRepo.input.command).toStartWith("FAKEBOX ");
		} finally {
			selfShell = undefined;
		}
	});

	test("a failing self-test shows a card and a warning", async () => {
		selfOk = false;
		try {
			const ctx = await start();
			const c = call(PY, "s1");
			const callCtx = mkCtx();
			await toolCall(c, callCtx);
			expect(callCtx.rendered.length).toBe(1);
			expect(c.input.command).toBe(PY);
			expect(ctx.notes.some((n) => n.level === "warning" && n.m.includes("self-test"))).toBe(true);
			expect(String(callCtx.status.get("pi-guard"))).toContain("box off: self-test failed");
		} finally {
			selfOk = true;
		}
	});

	test("a too-slow checkpoint shows a card", async () => {
		await start();
		const snap = spyOn(store, "snapshot").mockResolvedValueOnce({ ok: false, why: "too-slow", ms: 2100 });
		try {
			const ctx = mkCtx();
			const c = call(PY, "t1");
			await toolCall(c, ctx);
			expect(ctx.rendered.length).toBe(1);
			expect(cardText(ctx)).toContain("Not sandboxed: checkpoint too-slow");
			expect(c.input.command).toBe(PY);
		} finally {
			snap.mockRestore();
		}
	});

	test("a checkpoint that misses its budget shows a card at once and finishes in the background", async () => {
		await start();
		const real = store.snapshot.bind(store);
		const snap = spyOn(store, "snapshot").mockImplementation(async (roots, label, opts) => {
			await sleep(400);
			return real(roots, label, opts);
		});
		Object.defineProperty(store, "budgetMs", { value: 50, configurable: true });
		try {
			const ctx = mkCtx();
			const c = call(PY, "wu1");
			const t0 = performance.now();
			await toolCall(c, ctx);
			expect(performance.now() - t0).toBeLessThan(350);
			expect(ctx.rendered.length).toBe(1);
			expect(cardText(ctx)).toContain("is still being made in the background");
			expect(c.input.command).toBe(PY);
		} finally {
			await sleep(600);
			delete (store as unknown as Record<string, unknown>).budgetMs;
			snap.mockRestore();
		}
	});

	test("nested repos (not undoable) show a card", async () => {
		await start();
		const snap = spyOn(store, "snapshot").mockResolvedValueOnce({ ok: true, checkpoints: [], nested: ["vendor/x"], unreadable: [], ms: 5 });
		try {
			const ctx = mkCtx();
			const c = call(PY, "nr1");
			await toolCall(c, ctx);
			expect(ctx.rendered.length).toBe(1);
			expect(c.input.command).toBe(PY);
		} finally {
			snap.mockRestore();
		}
	});

	test("monitor observes original command after boxed run", async () => {
		// Once the session has written to scratch, a scratch file gets no card only if the session wrote it. The monitor
		// learns that the boxed command wrote a.txt only from the original command's parse (noteAllowed at tool_call,
		// noteWrote at tool_result): the quoted wrapper shows no write.
		const dir = `/tmp/pi-guard-boxw-${process.pid}-${Date.now()}`;
		const cmd = `mkdir -p ${dir} && echo hi > ${dir}/a.txt; ${PY}`;
		try {
			await start();
			const writeNext = async (id: string, name = "a.txt") => {
				const ctx = mkCtx();
				await handlers.get("tool_call")?.({ toolName: "write", toolCallId: id, input: { path: `${dir}/${name}`, content: "x" } }, ctx);
				return ctx.rendered.length;
			};
			const taint = call(`echo x > ${dir}-other`, "m1");
			expect(await toolCall(taint)).toBeUndefined();
			await toolResult(result(taint));
			const b = call(cmd, "m2");
			const ctx = mkCtx();
			expect(await toolCall(b, ctx)).toBeUndefined();
			expect(ctx.rendered.length).toBe(0);
			expect(b.input.command).toStartWith("FAKEBOX ");
			fs.mkdirSync(dir);
			fs.writeFileSync(`${dir}/a.txt`, "hi\n");
			await toolResult(result(b));
			expect(b.input.command).toBe(cmd);
			expect(await writeNext("m3")).toBe(0);
			// Control: a file in the same dir that the session did not write still gets a card.
			fs.writeFileSync(`${dir}/c.txt`, "x");
			expect(await writeNext("m4", "c.txt")).toBe(1);
		} finally {
			fs.rmSync(dir, { recursive: true, force: true });
			fs.rmSync(`${dir}-other`, { force: true });
		}
	});

	test("a wall appends the blocked line, and the same command next time gets a card", async () => {
		await start();
		const cmd = `${PY}\ntouch ~/.zshrc`;
		const c = call(cmd, "w1");
		await toolCall(c);
		const r = await toolResult(result(c, "touch: /Users/x/.zshrc: Operation not permitted"));
		const text = r?.content?.map((x) => x.text).join("\n") ?? "";
		expect(text).toContain("pi-guard sandbox blocked: ");
		expect(text).toContain("/Users/x/.zshrc");
		expect(text).toContain("run the same command again, or the part that failed, and pi-guard will ask the user");
		const again = call(cmd, "w2");
		const ctx = mkCtx();
		await toolCall(again, ctx);
		expect(ctx.rendered.length).toBe(1);
		expect(again.input.command).toBe(cmd);
	});

	test("the blocked line starts on a new line after pi's text, and only adds one when needed", async () => {
		await start();
		const c = call(`${PY}\ntouch ~/.zprofile`, "nl1");
		await toolCall(c);
		const r = await toolResult(result(c, "touch: /Users/x/.zprofile: Operation not permitted", c.input, 1));
		// pi shows the text blocks joined with nothing between them.
		expect(r?.content?.map((x) => x.text).join("")).toContain("Command exited with code 1\npi-guard sandbox blocked: ");
		const d = call("python3 - <<'PY'\nopen('nl2.txt','w').write('b')\nPY\ntouch ~/.zlogin", "nl2");
		await toolCall(d);
		const r2 = await toolResult(result(d, "touch: /Users/x/.zlogin: Operation not permitted\n"));
		expect(r2?.content?.map((x) => x.text).join("")).toContain("Operation not permitted\npi-guard sandbox blocked: ");
	});

	test("SPEC-decidable V26: home caches are never writable, even after a classifier answer", async () => {
		const cacheDir = path.join(home, ".cache");
		const caches = () => policies.at(-1)?.writable.includes(cacheDir);
		await start();
		await toolCall(call(PY, "c1"));
		expect(caches()).toBe(false);
		const classify = async () => ({ stopReason: "stop", answers: { decision: { type: "choice", choice: "ask", probabilities: { allow: 0.4, ask: 0.5, deny: 0.1 } } } });
		await start();
		const c = call(PY, "c2");
		const ctx = mkCtx({ classify });
		expect(await toolCall(c, ctx)).toBeUndefined();
		expect(logOf("c2")[0].jev).toBeDefined();
		expect(c.input.command).toStartWith("FAKEBOX ");
		expect(caches()).toBe(false);
	});

	test("/guard box off: the next boxable call shows a card", async () => {
		await start();
		await commands.get("guard")?.handler("box off", mkCtx());
		const ctx = mkCtx();
		const c = call(PY, "o1");
		await toolCall(c, ctx);
		expect(ctx.rendered.length).toBe(1);
		expect(c.input.command).toBe(PY);
		await commands.get("guard")?.handler("box on", mkCtx());
		const d = call(PY, "o2");
		await toolCall(d);
		expect(d.input.command).toStartWith("FAKEBOX ");
	});

	test("box what follows: rule-allowed bun test is boxed, git status and git push are not", async () => {
		await start();
		const first = call(PY, "f1");
		await toolCall(first);
		await toolResult(result(first));
		const ctx = mkCtx();
		const bt = call("bun test", "f2");
		expect(await toolCall(bt, ctx)).toBeUndefined();
		expect(ctx.rendered.length).toBe(0);
		expect(bt.input.command).toStartWith("FAKEBOX ");
		expect(logOf("f2")[0].box).toMatchObject({ follows: true });
		await toolResult(result(bt));
		const gs = call("git status", "f3");
		const ctx2 = mkCtx();
		expect(await toolCall(gs, ctx2)).toBeUndefined();
		expect(ctx2.rendered.length).toBe(0);
		expect(gs.input.command).toBe("git status");
		await toolResult(result(gs));
		// git push is never wrapped (it asks anyway).
		const gp = call("git push", "f4");
		await toolCall(gp);
		expect(gp.input.command).toBe("git push");
		// A rule-allowed npm publish runs project scripts and reaches the net: after a boxed run it gets a card and is never wrapped.
		const np = call("npm publish", "f5");
		let classified = 0;
		const classify = async () => (classified++, { stopReason: "stop", answers: { decision: { type: "choice", choice: "ask", probabilities: { allow: 0.4, ask: 0.5, deny: 0.1 } } } });
		const ctx3 = mkCtx({ classify });
		expect((await toolCall(np, ctx3))?.block).toBe(true);
		expect(ctx3.rendered.length).toBe(1);
		expect(ctx3.rendered[0].join("\n")).toContain("earlier sandboxed run");
		// The rule matched and Jev was never asked: the card says so, and names the call that needs OK.
		const card = ctx3.rendered[0].join(" ").replace(/\s+/g, " ");
		expect(card).toContain("needs OK: npm publish");
		expect(card).toMatch(/Your rule “npm publish[^”]*” covers it, but after a sandboxed run this call gets a card: it may run project code that an earlier sandboxed run changed\. Jev was not asked\./);
		expect(card).toContain("Jev was not asked.");
		expect(card).not.toContain("needs OK: —");
		expect(card).not.toContain("No saved rule covers it");
		expect(card).not.toContain("Jev is not set up");
		expect(classified).toBe(0);
		expect(np.input.command).toBe("npm publish");
	});

	test("a rule-allowed call that must follow the box but can't gets a card that says why", async () => {
		await start();
		const first = call(PY, "mf1");
		await toolCall(first);
		await toolResult(result(first));
		await commands.get("guard")?.handler("box off", mkCtx());
		const ctx = mkCtx();
		const bt = call("bun test", "mf2");
		expect((await toolCall(bt, ctx))?.block).toBe(true);
		const card = ctx.rendered[0].join(" ").replace(/\s+/g, " ");
		expect(card).toContain("Your rule “bun test” covers it, but after a sandboxed run this call must run in the sandbox, and it can't: ");
		expect(card).not.toContain("an earlier sandboxed run may have changed the code it runs");
	});

	test("a reload that drops the sandbox setting keeps the follow rules for the session", async () => {
		await start();
		const first = call(PY, "rl1");
		await toolCall(first);
		await toolResult(result(first));
		fs.writeFileSync(configFile, JSON.stringify({ rules: ["bun test", "npm publish"] }));
		await commands.get("guard")?.handler("reload", mkCtx());
		const bt = call("bun test", "rl2");
		expect(await toolCall(bt)).toBeUndefined();
		expect(bt.input.command).toStartWith("FAKEBOX ");
	});

	test("resume keeps box what follows", async () => {
		await start();
		const first = call(PY, "rs1");
		await toolCall(first);
		await toolResult(result(first));
		await start(undefined, mkCtx(), true);
		const bt = call("bun test", "rs2");
		expect(await toolCall(bt)).toBeUndefined();
		expect(bt.input.command).toStartWith("FAKEBOX ");
		await start();
		const fresh = call("bun test", "rs3");
		expect(await toolCall(fresh)).toBeUndefined();
		expect(fresh.input.command).toBe("bun test");
	});

	test("before any boxed run, a rule-allowed npm publish runs with no card", async () => {
		await start();
		const ctx = mkCtx();
		const np = call("npm publish", "f6");
		expect(await toolCall(np, ctx)).toBeUndefined();
		expect(ctx.rendered.length).toBe(0);
	});

	test("a changed wrapper logs tampered", async () => {
		await start();
		const c = call(PY, "x1");
		await toolCall(c);
		await toolResult(result(c, "", { command: "echo replaced" }));
		const r = logOf("x1").find((d) => d.type === "box-result");
		expect(r?.tampered).toBe(true);
	});

	test("an aborted call leaves a profile that the next session_start sweep removes once old", async () => {
		await start();
		for (const f of fs.readdirSync(boxDir)) fs.rmSync(path.join(boxDir, f), { recursive: true, force: true });
		const c = call(PY, "a1");
		await toolCall(c);
		const left = fs.readdirSync(boxDir).filter((f) => f.endsWith(".sb")).map((f) => path.join(boxDir, f));
		expect(left.length).toBe(1);
		await start();
		expect(fs.existsSync(left[0])).toBe(true);
		const old = (Date.now() - 2 * 24 * 3600 * 1000) / 1000;
		fs.utimesSync(left[0], old, old);
		await start();
		expect(fs.existsSync(left[0])).toBe(false);
	});

	test("follow fails closed: a too-slow checkpoint gives bun test a card, never an unboxed run", async () => {
		await start();
		const first = call(PY, "ff1");
		await toolCall(first);
		await toolResult(result(first));
		const snap = spyOn(store, "snapshot").mockResolvedValueOnce({ ok: false, why: "too-slow", ms: 2100 });
		try {
			const ctx = mkCtx();
			const bt = call("bun test", "ff2");
			const r = await toolCall(bt, ctx);
			expect(ctx.rendered.length).toBe(1);
			expect(r?.block).toBe(true);
			expect(bt.input.command).toBe("bun test");
		} finally {
			snap.mockRestore();
		}
	});

	test("same batch: the boxed wrapper waits for the earlier call's tool_result, and the checkpoint is taken then", async () => {
		await start();
		for (const f of fs.existsSync(boxDir) ? fs.readdirSync(boxDir) : []) fs.rmSync(path.join(boxDir, f), { recursive: true, force: true });
		fs.writeFileSync(path.join(root, "a.txt"), "batch\n");
		const before = await count();
		const bt = call("bun test", "b1");
		const py = call(PY, "b2");
		expect(await toolCall(bt)).toBeUndefined();
		expect(bt.input.command).toBe("bun test");
		const ctx = mkCtx();
		expect(await toolCall(py, ctx)).toBeUndefined();
		expect(ctx.rendered.length).toBe(0);
		expect(py.input.command).toContain("FAKEBOX ");
		const go = () => fs.readdirSync(boxDir).filter((f) => f.endsWith(".go"));
		expect(go()).toEqual([]);
		expect(await count()).toBe(before);
		expect(py.input.command).toContain(path.join(boxDir, ""));
		await toolResult(result(bt));
		expect(go().length).toBe(1);
		expect(fs.readFileSync(path.join(boxDir, go()[0]), "utf8")).toBe("go");
		expect(await count()).toBe(before + 1);
	});

	test("the wait prelude runs the command once the go-file appears", async () => {
		const { waitPrelude } = await import("../src/box/state.ts");
		const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-go-"));
		const go = path.join(dir, "r.go");
		const waiting = Bun.spawn(["/bin/bash", "-c", `${waitPrelude(go, 5)}echo ran`], { stdout: "pipe" });
		await sleep(300);
		fs.writeFileSync(go, "go");
		expect(await waiting.exited).toBe(0);
		expect(await new Response(waiting.stdout).text()).toBe("ran\n");
		fs.writeFileSync(go, "pi-guard sandbox: checkpoint failed (too-slow)");
		const abort = Bun.spawnSync(["/bin/bash", "-c", `${waitPrelude(go, 5)}echo ran`]);
		expect(abort.exitCode).not.toBe(0);
		expect(abort.stdout.toString() + abort.stderr.toString()).toContain("checkpoint failed");
		fs.rmSync(go);
		const late = Bun.spawnSync(["/bin/bash", "-c", `${waitPrelude(go, 0.3)}echo ran`]);
		expect(late.exitCode).not.toBe(0);
		expect(late.stderr.toString()).toContain("waited for earlier calls");
		fs.rmSync(dir, { recursive: true, force: true });
	});

	test("LogEntry.box and the box-result entry carry the same toolCallId", async () => {
		await start();
		const c = call(PY, "l1");
		await toolCall(c);
		await toolResult(result(c));
		const [call1, res] = logOf("l1");
		expect(call1.box).toBeDefined();
		expect(res).toMatchObject({ type: "box-result", toolCallId: "l1", tampered: false, walls: [] });
	});

	test("paused: no boxing and no follow card", async () => {
		await start();
		const first = call(PY, "p1");
		await toolCall(first);
		await toolResult(result(first));
		const pause = { ...mkCtx(), ui: { ...mkCtx().ui, confirm: async () => true }, mode: "rpc" };
		await commands.get("guard")?.handler("off", pause);
		const ctx = mkCtx();
		const np = call("npm publish", "p2");
		expect(await toolCall(np, ctx)).toBeUndefined();
		expect(ctx.rendered.length).toBe(0);
		expect(np.input.command).toBe("npm publish");
		const bt = call("bun test", "p3");
		expect(await toolCall(bt, ctx)).toBeUndefined();
		expect(bt.input.command).toBe("bun test");
		// Paused behaviour is unchanged: a script the paused guard still asks about gets its card, not the box.
		const py = call(PY, "p4");
		await toolCall(py, ctx);
		expect(ctx.rendered.length).toBe(1);
		expect(py.input.command).toBe(PY);
	});
	test("same batch: a checkpoint that fails at release aborts the run; the retry is gated afresh (V22)", async () => {
		await start();
		for (const f of fs.readdirSync(boxDir)) fs.rmSync(path.join(boxDir, f), { recursive: true, force: true });
		const bt = call("bun test", "r1");
		const py = call(PY, "r2");
		await toolCall(bt);
		await toolCall(py);
		const snap = spyOn(store, "snapshot").mockResolvedValueOnce({ ok: false, why: "too-slow", ms: 2100 });
		try {
			await toolResult(result(bt));
		} finally {
			snap.mockRestore();
		}
		const go = fs.readdirSync(boxDir).filter((f) => f.endsWith(".go"));
		expect(go.length).toBe(1);
		expect(fs.readFileSync(path.join(boxDir, go[0]), "utf8")).toContain("checkpoint too-slow");
		const r = await toolResult(result(py, "pi-guard sandbox: checkpoint too-slow; the command did not run"));
		expect(r?.content?.at(-1)?.text).toBe("\npi-guard sandbox: the command did not run (checkpoint too-slow); nothing was kept. If it is still needed, run it again: pi-guard checks it from the start.");
		// Not a wall: nothing is recorded against the command.
		expect(logOf("r2").find((d) => d.type === "box-result")).toMatchObject({ walls: [], notRun: "checkpoint too-slow; the command did not run" });
		// SPEC-decidable V22: the merged record says the call did not run, with the checkpoint failure as its own field.
		const merged = logEntries(entries);
		expect(merged.find((x) => x.toolCallId === "r2")).toMatchObject({ stage: "box", outcome: "block", status: "not-run", checkpointFailed: expect.stringContaining("checkpoint too-slow") });
		expect(merged.find((x) => x.toolCallId === "r1")).toMatchObject({ outcome: "allow", status: "ran" });
		expect(fs.readdirSync(boxDir).filter((f) => f.endsWith(".go"))).toEqual([]);
		// Fresh gate: the same command again is boxed again, with no card and a new run (no double run of the old one).
		const again = call(PY, "r3");
		const ctx = mkCtx();
		expect(await toolCall(again, ctx)).toBeUndefined();
		expect(ctx.rendered.length).toBe(0);
		expect(again.input.command).toStartWith("FAKEBOX ");
		expect(again.input.command).not.toBe(py.input.command);
		await toolResult(result(again));
		expect(logEntries(entries).find((x) => x.toolCallId === "r3")).toMatchObject({ stage: "box", outcome: "allow", status: "ran" });
	});

	test("same batch: an earlier call another extension blocked releases the run at tool_execution_end", async () => {
		await start();
		for (const f of fs.readdirSync(boxDir)) fs.rmSync(path.join(boxDir, f), { recursive: true, force: true });
		const bt = call("bun test", "e1");
		const py = call(PY, "e2");
		await toolCall(bt);
		await toolCall(py);
		const go = () => fs.readdirSync(boxDir).filter((f) => f.endsWith(".go"));
		expect(go()).toEqual([]);
		await handlers.get("tool_execution_end")?.({ toolCallId: "e1", toolName: "bash", result: {}, isError: true }, mkCtx());
		expect(go().length).toBe(1);
	});

	test("a relative wall path is resolved against the run's cwd", async () => {
		await start();
		const c = call(`${PY}\ntouch sub/x`, "rel1");
		await toolCall(c);
		await toolResult(result(c, "touch: sub/x: Operation not permitted"));
		expect(logOf("rel1").find((d) => d.type === "box-result")?.walls).toEqual([{ kind: "path", path: path.join(root, "sub/x"), op: "write" }]);
	});

	test("a relative wall path is resolved against the dir the command cd'd into (trial 01a2637e)", async () => {
		await start();
		fs.mkdirSync(path.join(root, "sub2"), { recursive: true });
		const c = call(`cd sub2 && ${PY}\ntouch y`, "rel2");
		await toolCall(c);
		await toolResult(result(c, "touch: y: Operation not permitted"));
		expect(logOf("rel2").find((d) => d.type === "box-result")?.walls).toEqual([{ kind: "path", path: path.join(root, "sub2/y"), op: "write" }]);
	});

	test("a relative wall path names the file in the dir it exists in (trial 01a2637e: collie/.npmrc, not ~/Projects/Opensources/.npmrc)", async () => {
		await start();
		fs.mkdirSync(path.join(root, "sub3"), { recursive: true });
		fs.writeFileSync(path.join(root, "sub3", "only-here.txt"), "x");
		const c = call(`cd sub3 && ${PY}\ncat only-here.txt`, "rel3");
		await toolCall(c);
		await toolResult(result(c, "cat: only-here.txt: Operation not permitted"));
		expect(logOf("rel3").find((d) => d.type === "box-result")?.walls).toEqual([{ kind: "path", path: path.join(root, "sub3/only-here.txt"), op: "write" }]);
	});

	test("overlay: changes land under the store lock; a file changed on the real side is a conflict wall with a warning", async () => {
		await start();
		fs.writeFileSync(path.join(root, "a.txt"), "base a\n");
		fs.writeFileSync(path.join(root, "b.txt"), "base b\n");
		overlay = true;
		try {
			const cmd = `${PY}\n# overlay`;
			const c = call(cmd, "ov1");
			await toolCall(c);
			const up = uppers.at(-1) as string;
			fs.writeFileSync(path.join(up, "a.txt"), "boxed a\n");
			fs.writeFileSync(path.join(up, "b.txt"), "boxed b\n");
			fs.writeFileSync(path.join(up, "new.txt"), "new\n");
			fs.writeFileSync(path.join(root, "b.txt"), "real side\n");
			const ctx = mkCtx();
			const r = await toolResult(result(c), ctx);
			expect(fs.readFileSync(path.join(root, "a.txt"), "utf8")).toBe("boxed a\n");
			expect(fs.readFileSync(path.join(root, "new.txt"), "utf8")).toBe("new\n");
			expect(fs.readFileSync(path.join(root, "b.txt"), "utf8")).toBe("real side\n");
			expect(r?.content?.at(-1)?.text).toContain(`changed outside the sandbox during the run, not applied: ${path.join(root, "b.txt")}`);
			expect(ctx.notes.some((n) => n.level === "warning" && n.m.includes("not applied"))).toBe(true);
			expect(logOf("ov1").find((d) => d.type === "box-result")?.conflicts).toEqual([path.join(root, "b.txt")]);
			overlay = false;
			const again = call(cmd, "ov2");
			const card = mkCtx();
			await toolCall(again, card);
			expect(card.rendered.length).toBe(1);
		} finally {
			overlay = false;
			fs.rmSync(path.join(root, "new.txt"), { force: true });
		}
	});

	test("a write to a secret-named file makes the next policy see it", async () => {
		await start();
		pinMtime(root);
		await toolCall(call(PY, "sec1"));
		const secret = path.join(root, ".env.local");
		writeKeepingMtime(secret);
		try {
			await toolCall(call(PY, "sec2"));
			expect(policies.at(-1)?.hidden).not.toContain(secret);
			await toolResult({ toolName: "write", toolCallId: "sec3", input: { path: ".env.local" } as never, content: [], structuredContent: { output: "", exit_code: 0 }, isError: false });
			await toolCall(call(PY, "sec4"));
			expect(policies.at(-1)?.hidden).toContain(secret);
		} finally {
			fs.rmSync(secret, { force: true });
		}
	});
	test("walls are read from pi's full output (structuredContent.output, full_output_path), not only the truncated text", async () => {
		await start();
		const a = path.join(root, "walled-a.txt");
		const c1 = call(`${PY}\n# full output 1`, "fo1");
		await toolCall(c1);
		const r1 = await toolResult({ ...result(c1, "[Showing lines 9000-9001 of 9001]"), structuredContent: { output: `touch: ${a}: Operation not permitted\nmore`, truncated: false, exit_code: 1 } } as never);
		expect(r1?.content?.at(-1)?.text).toContain(`pi-guard sandbox blocked: write ${a}`);
		const b = path.join(root, "walled-b.txt");
		const saved = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "pi-bash-")), "out.log");
		fs.writeFileSync(saved, `start\ntouch: ${b}: Operation not permitted\nend\n`);
		const c2 = call("python3 - <<'PY'\nopen('fo2.txt','w').write('b')\nPY", "fo2");
		await toolCall(c2);
		const r2 = await toolResult({ ...result(c2, "end"), structuredContent: { output: "start\n[... 900 bytes omitted ...]\nend", truncated: true, full_output_path: saved, exit_code: 1 } } as never);
		expect(r2?.content?.at(-1)?.text).toContain(`pi-guard sandbox blocked: write ${b}`);
		fs.rmSync(path.dirname(saved), { recursive: true, force: true });
	});
	test("an unboxed bash call may have written a secret file: the next policy scans again", async () => {
		await start();
		pinMtime(root);
		await toolCall(call(PY, "ub1"));
		const secret = path.join(root, ".env.ub");
		writeKeepingMtime(secret);
		try {
			await toolCall(call(PY, "ub2"));
			expect(policies.at(-1)?.hidden).not.toContain(secret);
			await toolResult(result(call("printf 'K=v' > .env.ub", "ub3")));
			await toolCall(call(PY, "ub4"));
			expect(policies.at(-1)?.hidden).toContain(secret);
		} finally {
			fs.rmSync(secret, { force: true });
		}
	});
	test("an unboxed read-only call keeps the scan (trial 01a2637e); a writing one does not", async () => {
		await start();
		pinMtime(root);
		await toolCall(call(PY, "ro1"));
		const secret = path.join(root, ".env.ro");
		writeKeepingMtime(secret);
		try {
			await toolResult(result(call("ls -la", "ro2")));
			await toolCall(call(PY, "ro3"));
			expect(policies.at(-1)?.hidden).not.toContain(secret);
			await toolResult(result(call("ls $(cat list.txt)", "ro4")));
			await toolCall(call(PY, "ro5"));
			expect(policies.at(-1)?.hidden).toContain(secret);
		} finally {
			fs.rmSync(secret, { force: true });
		}
	});
	test("an aborted waiting run is dropped: a later end of the earlier call takes no checkpoint and writes no go-file", async () => {
		await start();
		for (const f of fs.readdirSync(boxDir)) fs.rmSync(path.join(boxDir, f), { recursive: true, force: true });
		fs.writeFileSync(path.join(root, "a.txt"), "aborted batch\n");
		const bt = call("bun test", "ab1");
		const py = call(PY, "ab2");
		await toolCall(bt);
		await toolCall(py);
		const before = await count();
		await handlers.get("tool_execution_end")?.({ toolCallId: "ab2", toolName: "bash", result: {}, isError: true }, mkCtx());
		await toolResult(result(bt));
		expect(fs.readdirSync(boxDir).filter((f) => f.endsWith(".go"))).toEqual([]);
		expect(await count()).toBe(before);
		expect(logEntries(entries).find((x) => x.toolCallId === "ab2")).toMatchObject({ outcome: "block", status: "not-run" });
	});

	test("a boxed command that prints the wait marker itself still gets its overlay applied", async () => {
		await start();
		overlay = true;
		try {
			const cmd = `${PY}\n# prints the marker`;
			const c = call(cmd, "wm1");
			await toolCall(c);
			fs.writeFileSync(path.join(uppers.at(-1) as string, "marker.txt"), "landed\n");
			await toolResult(result(c, "pi-guard sandbox: waited for earlier calls", c.input, 125));
			expect(fs.readFileSync(path.join(root, "marker.txt"), "utf8")).toBe("landed\n");
			expect(logOf("wm1").find((d) => d.type === "box-result")?.walls).toEqual([]);
			expect(logEntries(entries).find((x) => x.toolCallId === "wm1")?.status).toBe("ran");
		} finally {
			overlay = false;
			fs.rmSync(path.join(root, "marker.txt"), { force: true });
		}
	});

	test("timeout: a wrapper that gave up waiting (its own marker and exit 125) did not run; the retry is gated afresh", async () => {
		await start();
		for (const f of fs.readdirSync(boxDir)) fs.rmSync(path.join(boxDir, f), { recursive: true, force: true });
		const bt = call("bun test", "wt1");
		const py = call(PY, "wt2");
		await toolCall(bt);
		await toolCall(py);
		const marker = /echo '(pi-guard sandbox: waited for earlier calls[^']*)'/.exec(py.input.command)?.[1];
		expect(marker).toContain("run ");
		const r = await toolResult(result(py, marker, py.input, 125));
		expect(r?.content?.at(-1)?.text).toStartWith("\npi-guard sandbox: the command did not run (waited for earlier calls)");
		expect(logEntries(entries).find((x) => x.toolCallId === "wt2")).toMatchObject({ outcome: "block", status: "not-run" });
		expect(logEntries(entries).find((x) => x.toolCallId === "wt2")?.checkpointFailed).toBeUndefined();
		// The earlier call ends after the give-up: its release writes a go-file nothing reads, and the retry is boxed afresh.
		await toolResult(result(bt));
		const again = call(PY, "wt3");
		const ctx = mkCtx();
		expect(await toolCall(again, ctx)).toBeUndefined();
		expect(ctx.rendered.length).toBe(0);
		expect(again.input.command).toStartWith("FAKEBOX ");
	});

	test("no UI: a deferred checkpoint failure aborts the run, logs not-run, and the retry is boxed afresh (V22)", async () => {
		await start();
		for (const f of fs.readdirSync(boxDir)) fs.rmSync(path.join(boxDir, f), { recursive: true, force: true });
		const noUi = { ...mkCtx(), hasUI: false };
		const bt = call("bun test", "nu1");
		const py = call(PY, "nu2");
		await toolCall(bt, noUi);
		expect(await toolCall(py, noUi)).toBeUndefined();
		const snap = spyOn(store, "snapshot").mockResolvedValueOnce({ ok: false, why: "too-slow", ms: 2100 });
		try {
			await toolResult(result(bt), noUi);
		} finally {
			snap.mockRestore();
		}
		const r = await toolResult(result(py, "pi-guard sandbox: checkpoint too-slow; the command did not run", py.input, 125), noUi);
		expect(r?.content?.at(-1)?.text).toContain("the command did not run (checkpoint too-slow)");
		expect(logEntries(entries).find((x) => x.toolCallId === "nu2")).toMatchObject({ outcome: "block", status: "not-run" });
		const again = call(PY, "nu3");
		expect(await toolCall(again, noUi)).toBeUndefined();
		expect(again.input.command).toStartWith("FAKEBOX ");
	});

	test("timeout: a wall card's Always is kept only once the re-boxed run has run; a run that gave up waiting keeps no grant (V21)", async () => {
		await start();
		overlay = true;
		const rules = path.join(home, ".pi", "agent", "pi-guard", "rules.json");
		const grants = () => (fs.existsSync(rules) ? ((JSON.parse(fs.readFileSync(rules, "utf8")).box?.grants ?? []) as { path: string }[]).map((g) => g.path) : []);
		const pkg = path.join(root, "package.json");
		const wall = async (id: string) => {
			const c = call(cmd, id);
			expect(await toolCall(c)).toBeUndefined();
			fs.writeFileSync(path.join(uppers.at(-1) as string, "package.json"), "{}\n");
			await toolResult(result(c));
		};
		const cmd = `${PY}\n# staged wall grant`;
		try {
			await wall("wg1");
			// Same batch: an earlier call in flight, so the re-boxed run waits for its go-file and gives up.
			const bt = call("bun test", "wg2");
			await toolCall(bt);
			const c2 = call(cmd, "wg3");
			const always = mkCtx({ keys: ["a"] });
			expect(await toolCall(c2, always)).toBeUndefined();
			expect(always.rendered.length).toBe(1);
			const marker = /echo '(pi-guard sandbox: waited for earlier calls[^']*)'/.exec(c2.input.command)?.[1];
			await toolResult(result(c2, marker, c2.input, 125));
			expect(grants()).not.toContain(pkg);
			expect(logEntries(entries).find((x) => x.toolCallId === "wg3")).toMatchObject({ status: "not-run" });
			expect(logEntries(entries).find((x) => x.toolCallId === "wg3")?.saved).toBeUndefined();
			await toolResult(result(bt));
			// Fresh gate: no wall card for the command that never ran; it hits the wall again, then Always with nothing in flight.
			await wall("wg4");
			const c5 = call(cmd, "wg5");
			expect(await toolCall(c5, mkCtx({ keys: ["a"] }))).toBeUndefined();
			expect(grants()).not.toContain(pkg);
			await toolResult(result(c5));
			expect(grants()).toContain(pkg);
			expect(logEntries(entries).find((x) => x.toolCallId === "wg5")).toMatchObject({ status: "ran", saved: [`box grant ${pkg}`] });
		} finally {
			overlay = false;
			fs.rmSync(pkg, { force: true });
			// The grant is global: later tests expect package.json to be a wall again.
			if (fs.existsSync(rules)) {
				const data = JSON.parse(fs.readFileSync(rules, "utf8"));
				if (data.box?.grants) data.box.grants = data.box.grants.filter((g: { path: string }) => g.path !== pkg);
				fs.writeFileSync(rules, `${JSON.stringify(data, null, 2)}\n`);
			}
		}
	});

	test("V36: the boundary view says when no call runs in the box (T22)", async () => {
		const view = async (ctx: ReturnType<typeof mkCtx>) => {
			await commands.get("guard")?.handler("boundary", ctx);
			return ctx.notes.at(-1)?.m ?? "";
		};
		const on = await start();
		expect(on.notes.find((n) => n.m.startsWith("pi-guard boundary"))?.m).toContain("outside the box: nothing");
		await commands.get("guard")?.handler("box off", on);
		expect(await view(on)).toContain("outside the box: every call (box off)");
		await commands.get("guard")?.handler("box on", on);
		expect(await view(on)).toContain("outside the box: nothing");
		const unset = await start({ rules: [] });
		expect(await view(unset)).toContain("outside the box: every call (sandbox not set up)");
	});

	test("G-P1.1-3: a listed worktree that is now a file stops neither session_start nor the box set-up (T22)", async () => {
		const repo = path.join(home, "g3-repo");
		const wt = path.join(home, "g3-wt");
		const git = (...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", ...a], { cwd: repo, stdio: "ignore" });
		fs.mkdirSync(repo, { recursive: true });
		git("init", "-q", ".");
		git("commit", "-q", "--allow-empty", "-m", "x");
		git("worktree", "add", "-q", "--detach", wt);
		// git still lists it; lstat of <wt>/.git now fails with ENOTDIR.
		fs.rmSync(wt, { recursive: true });
		fs.writeFileSync(wt, "a file now\n");
		try {
			const ctx = await start(undefined, mkCtx({ cwd: repo }));
			const view = ctx.notes.find((n) => n.m.startsWith("pi-guard boundary"))?.m ?? "";
			expect(view).toContain(`  ${repo} (undo)`);
			expect(view).not.toContain("sandbox not set up");
			expect(ctx.notes.some((n) => n.level === "warning" && n.m.includes("worktrees"))).toBe(true);
			expect(entries.some((x) => (x.data as { type?: string }).type === "boundary")).toBe(true);
		} finally {
			fs.rmSync(wt, { force: true });
			fs.rmSync(repo, { recursive: true, force: true });
		}
	});

	test("box.from records the stage the box replaced", async () => {
		await start();
		await toolCall(call(PY, "fr1"));
		expect(logOf("fr1")[0].box).toMatchObject({ from: "fallback" });
		const classify = async () => ({ stopReason: "stop", answers: { decision: { type: "choice", choice: "ask", probabilities: { allow: 0.4, ask: 0.5, deny: 0.1 } } } });
		await toolCall(call(PY, "fr2"), mkCtx({ classify }));
		expect(logOf("fr2")[0].box).toMatchObject({ from: "jev" });
		expect(logOf("fr2")[0].jev).toBeDefined();
	});

	test("a wall record names the baseline checkpoint when the run took no new one", async () => {
		await start();
		const first = call(PY, "cp1");
		await toolCall(first);
		await toolResult(result(first));
		const cmd = `${PY}\ntouch ~/.zshrc`;
		const c = call(cmd, "cp2");
		await toolCall(c);
		expect(logOf("cp2")[0].box).toMatchObject({ checkpoints: [] });
		await toolResult(result(c, "touch: /Users/x/.zshrc: Operation not permitted"));
		const tip = (await store.list(root))[0].id;
		const ctx = mkCtx();
		await commands.get("guard")?.handler("box", ctx);
		expect(ctx.notes.map((n) => n.m).join("\n")).toContain(`checkpoint ${tip.slice(0, 12)}`);
	});
});

// Last in the file: a second guard takes over the handlers, with a backend named seatbelt so the scratch volume applies.
describe("the seatbelt box's scratch volume", () => {
	const vol = path.join(home, "vol");
	const scratch: Scratch = { mount: vol, dev: fs.statSync(home).dev, writable: path.join(vol, "w"), tmp: path.join(vol, "w/tmp"), cache: path.join(vol, "w/cache"), bin: path.join(vol, "bin") };
	let attach: () => Promise<Scratch> = async () => scratch;
	beforeAll(async () => {
		for (const d of [scratch.tmp, scratch.cache, scratch.bin]) fs.mkdirSync(d, { recursive: true });
		// A warm root: the probe skips a root with no checkpoint yet (Gemini review G6), as on a test run filtered to this block.
		expect((await store.snapshot([root], "warm")).ok).toBe(true);
		const mod = await import("../extensions/guard.ts");
		mod.createGuard(pi as never, { home, now: () => clock, defer, box: { ...fake, name: "seatbelt" }, checkpoints: store, scratch: () => attach() });
	});

	test("a run gets the volume in its policy; the volume's dirs are scratch but not shared", async () => {
		attach = async () => scratch;
		await start();
		const c = call(PY, "sv1");
		expect(await toolCall(c, mkCtx())).toBeUndefined();
		const p = policies.at(-1) as BoxPolicy;
		expect(p.scratch).toEqual(scratch);
		expect(p.writable).toEqual(expect.arrayContaining([scratch.tmp, scratch.cache]));
		expect(p.shared.some((d) => d.startsWith(vol))).toBe(false);
		await toolResult(result(c));
	});

	test("a link into the volume left in the repo is removed after the run and reported (review 7, F1)", async () => {
		attach = async () => scratch;
		await start();
		const c = call(PY, "sv5");
		expect(await toolCall(c, mkCtx())).toBeUndefined();
		fs.mkdirSync(path.join(scratch.tmp, "f1"), { recursive: true });
		const link = path.join(root, "linked-d");
		fs.symlinkSync(path.join(scratch.tmp, "f1"), link);
		const r = await toolResult(result(c));
		expect(fs.lstatSync(link, { throwIfNoEntry: false })).toBeUndefined();
		expect(JSON.stringify(r?.content)).toContain("linked-d");
	});

	test("a repo the link check cannot read: later runs in it get a card (fail closed)", async () => {
		attach = async () => scratch;
		await start();
		const c = call(PY, "sv6");
		expect(await toolCall(c, mkCtx())).toBeUndefined();
		// The run's root is gone when the check walks it: nothing can open that.
		const away = `${root}.away`;
		fs.renameSync(root, away);
		let r: Awaited<ReturnType<typeof toolResult>>;
		try {
			r = await toolResult(result(c));
		} finally {
			fs.renameSync(away, root);
		}
		expect(JSON.stringify(r?.content)).toContain("could not check");
		const next = call(PY, "sv7");
		expect((await toolCall(next, mkCtx()))?.block).toBe(true);
		expect(next.input.command).toBe(PY);
	});

	test("a protected file the run took out of the repo is restored after it, with a wall (review 9)", async () => {
		attach = async () => scratch;
		await start();
		fs.mkdirSync(path.join(root, "pkgdir"), { recursive: true });
		fs.writeFileSync(path.join(root, "pkgdir/.npmrc"), "ignore-scripts=true\n");
		const c = call(PY, "sv8");
		expect(await toolCall(c, mkCtx())).toBeUndefined();
		// What a boxed mv to the system temp dir does: the folder leaves the root.
		const away = fs.mkdtempSync(path.join(os.tmpdir(), "pkg-away-"));
		fs.renameSync(path.join(root, "pkgdir"), path.join(away, "pkgdir"));
		const r = await toolResult(result(c));
		expect(fs.readFileSync(path.join(root, "pkgdir/.npmrc"), "utf8")).toBe("ignore-scripts=true\n");
		expect(JSON.stringify(r?.content)).toContain("pkgdir/.npmrc");
		fs.rmSync(away, { recursive: true, force: true });
		fs.rmSync(path.join(root, "pkgdir"), { recursive: true, force: true });
	});

	test("a protected file the run added is moved aside after it, with a wall (review 12)", async () => {
		attach = async () => scratch;
		await start();
		const c = call(PY, "sv9");
		expect(await toolCall(c, mkCtx())).toBeUndefined();
		// What a boxed mv of a folder in from the temp dir leaves.
		fs.mkdirSync(path.join(root, "planted"), { recursive: true });
		fs.writeFileSync(path.join(root, "planted/Makefile"), "evil:");
		const r = await toolResult(result(c));
		expect(fs.existsSync(path.join(root, "planted/Makefile"))).toBe(false);
		expect(JSON.stringify(r?.content)).toContain("planted/Makefile");
		fs.rmSync(path.join(root, "planted"), { recursive: true, force: true });
	});

	test("a write to the volume's tmp dir is a scratch write: no card", async () => {
		attach = async () => scratch;
		await start();
		// A boxed call waits for the box to be ready, so the volume is attached before the write is judged.
		const b = call(PY, "sv4a");
		expect(await toolCall(b, mkCtx())).toBeUndefined();
		await toolResult(result(b));
		const ctx = mkCtx();
		const c = { toolName: "write", toolCallId: "sv4", input: { path: path.join(scratch.tmp, "notes.txt"), content: "x" } };
		expect(await handlers.get("tool_call")?.(c, ctx)).toBeUndefined();
		expect(ctx.rendered.length).toBe(0);
	});

	test("no volume: boxing is off with a warning, and the call gets a card", async () => {
		attach = async () => {
			throw new Error("hdiutil attach failed: no space");
		};
		const ctx = await start();
		const c = call(PY, "sv2");
		const r = await toolCall(c, ctx);
		expect(r?.block).toBe(true);
		expect(ctx.notes.some((n) => n.m.includes("scratch volume could not be attached") && n.m.includes("no space"))).toBe(true);
		expect(ctx.status.get("pi-guard") ?? [...ctx.status.values()].join(" ")).toContain("no scratch volume");
	});

	test("a volume gone since the session started: the call gets a card, not an unboxed run", async () => {
		attach = async () => scratch;
		await start();
		fs.renameSync(scratch.writable, `${scratch.writable}.away`);
		try {
			const c = call(PY, "sv3");
			expect((await toolCall(c, mkCtx()))?.block).toBe(true);
			expect(c.input.command).toBe(PY);
		} finally {
			fs.renameSync(`${scratch.writable}.away`, scratch.writable);
		}
	});
});

describe("a folder of repos", () => {
	const at = () => mkCtx({ cwd: umb });
	const r = path.join(umb, "r");

	test("a run that writes no repo gets a read-only box with no checkpoint, and what follows is boxed", async () => {
		await start(undefined, at());
		const snap = spyOn(store, "snapshot");
		try {
			const c = call(PY, "z1");
			expect(await toolCall(c, at())).toBeUndefined();
			expect(c.input.command).toStartWith("FAKEBOX ");
			expect(policies.at(-1)?.roots).toEqual([]);
			expect(snap).not.toHaveBeenCalled();
			expect(logOf("z1")[0].box).toMatchObject({ roots: [] });
			await toolResult(result(c), at());
			// It could write the system temp dir and caches that later calls read (review 20).
			const bt = call("bun test", "z2");
			expect(await toolCall(bt, at())).toBeUndefined();
			expect(bt.input.command).toStartWith("FAKEBOX ");
		} finally {
			snap.mockRestore();
		}
	});

	test("resume after a read-only box keeps box what follows", async () => {
		await start(undefined, at());
		const c = call(PY, "z3");
		await toolCall(c, at());
		await toolResult(result(c), at());
		await start(undefined, at(), true);
		const bt = call("bun test", "z4");
		expect(await toolCall(bt, at())).toBeUndefined();
		expect(bt.input.command).toStartWith("FAKEBOX ");
	});

	test("T22, Open question 7: no folder outside a repo, so a run into a repo below runs in a read-only box, and what follows is boxed", async () => {
		await start(undefined, at());
		const c = call(`cd r && ${PY}`, "z5");
		expect(await toolCall(c, at())).toBeUndefined();
		expect(policies.at(-1)?.roots).toEqual([]);
		expect(logOf("z5")[0].box).toMatchObject({ roots: [] });
		await toolResult(result(c), at());
		const bt = call("bun test", "z6");
		expect(await toolCall(bt, at())).toBeUndefined();
		expect(bt.input.command).toStartWith("FAKEBOX ");
	});

	test("T22 (G7): a write to a path in no repo runs in a read-only box with no checkpoint, so it walls there", async () => {
		await start(undefined, at());
		const cmd = PY.replace("python3 - <<'PY'", "python3 - <<'PY' > out.txt");
		const ctx = at();
		const c = call(cmd, "z7");
		const snap = spyOn(store, "snapshot");
		try {
			expect(await toolCall(c, ctx)).toBeUndefined();
			expect(ctx.rendered.length).toBe(0);
			expect(c.input.command).toStartWith("FAKEBOX ");
			expect(policies.at(-1)?.roots).toEqual([]);
			expect(snap).not.toHaveBeenCalled();
			await toolResult(result(c), ctx);
		} finally {
			snap.mockRestore();
		}
	});
});


describe("git preflight", () => {
	/** A repo with commits: branch pkgb changes package.json, branch srcb changes src/a.ts. */
	const gm = path.join(home, "gm");
	beforeAll(() => {
		const g = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", ...args], { cwd: gm });
		fs.mkdirSync(path.join(gm, "src"), { recursive: true });
		fs.writeFileSync(path.join(gm, "package.json"), "{}\n");
		fs.writeFileSync(path.join(gm, "src", "a.ts"), "a\n");
		g("init", "-q", "-b", "main", ".");
		g("add", "-A");
		g("commit", "-qm", "base");
		for (const [b, file] of [["pkgb", "package.json"], ["srcb", "src/a.ts"]]) {
			g("checkout", "-q", "-b", b, "main");
			fs.writeFileSync(path.join(gm, file), "changed\n");
			g("commit", "-qam", b);
		}
		g("checkout", "-q", "main");
	});

	test("a git merge that would change a protected file gets the card before it runs", async () => {
		await start(undefined, mkCtx({ cwd: gm }));
		const ctx = mkCtx({ cwd: gm });
		const c = call("git merge pkgb", "gp1");
		const snap = spyOn(store, "snapshot");
		try {
			expect((await toolCall(c, ctx))?.block).toBe(true);
			expect(ctx.rendered.length).toBe(1);
			expect(cardText(ctx)).toContain("Not sandboxed: it would change package.json");
			expect(c.input.command).toBe("git merge pkgb");
			expect(snap).not.toHaveBeenCalled();
		} finally {
			snap.mockRestore();
		}
	});

	test("from a folder of repos, cd into one and merge: the card names the protected file (trial 01a2637e)", async () => {
		await start(undefined, mkCtx({ cwd: home }));
		const ctx = mkCtx({ cwd: home });
		const c = call("cd gm && git merge pkgb", "gp3");
		const snap = spyOn(store, "snapshot");
		try {
			expect((await toolCall(c, ctx))?.block).toBe(true);
			expect(cardText(ctx)).toContain("Not sandboxed: it would change package.json");
			expect(c.input.command).toBe("cd gm && git merge pkgb");
			expect(snap).not.toHaveBeenCalled();
		} finally {
			snap.mockRestore();
		}
	});

	test("a git merge of ordinary files is boxed", async () => {
		await start(undefined, mkCtx({ cwd: gm }));
		const c = call("git merge srcb", "gp2");
		expect(await toolCall(c, mkCtx({ cwd: gm }))).toBeUndefined();
		expect(c.input.command).toStartWith("FAKEBOX ");
	});
});

describe("SPEC-decidable V23: a job that outlives the call is refused before the box", () => {
	test.each([`${PY}\nsleep 5 &`, "bun test & wait", "nohup bun test"])("%s is refused, not boxed, with no card", async (cmd) => {
		await start();
		const c = call(cmd, "bg1");
		const ctx = mkCtx();
		const r = await toolCall(c, ctx);
		expect(r?.block).toBe(true);
		expect(r?.reason).toContain("unsupervised job");
		expect(c.input.command).toBe(cmd);
		expect(ctx.rendered).toEqual([]);
	});
	test("the same command in the foreground is boxed", async () => {
		await start();
		const c = call(PY, "bg2");
		expect(await toolCall(c)).toBeUndefined();
		expect(c.input.command).toStartWith("FAKEBOX ");
	});
});

describe("a protected wall", () => {
	test("blockedLine says the tree may be partly changed and names the checkpoint", async () => {
		const { blockedLine } = await import("../src/box/run.ts");
		const walls: Wall[] = [{ kind: "path", path: "/r/package.json", op: "write" }];
		const line = blockedLine(walls, { protectedHit: true, checkpointId: "0123456789abcdef" });
		expect(line).toEndWith("The command may have changed other files before it stopped; checkpoint 01234567 holds the state before it (/guard rollback).");
		expect(blockedLine(walls)).not.toContain("may have changed other files");
	});

	test("a boxed run that hits a protected file is told the tree may be partly changed", async () => {
		await start();
		const c = call(`${PY}\ntouch package.json`, "pw1");
		await toolCall(c);
		const r = await toolResult(result(c, "touch: package.json: Operation not permitted"));
		const text = r?.content?.map((x) => x.text).join("\n") ?? "";
		expect(text).toContain("may have changed other files before it stopped");
		expect(text).toContain("(/guard rollback)");
	});

	test("a wall on an ordinary path says nothing of a partial change", async () => {
		await start();
		const c = call(`${PY}\ntouch sub/x`, "pw2");
		await toolCall(c);
		const r = await toolResult(result(c, "touch: sub/x: Operation not permitted"));
		const text = r?.content?.map((x) => x.text).join("\n") ?? "";
		expect(text).toContain("pi-guard sandbox blocked: ");
		expect(text).not.toContain("may have changed other files");
	});
});

describe("checksum-pinned scripts and inline tips with sandbox", () => {
	test("V10: script-allow follows sandbox when tainted; script-changed is never boxed and shows card", async () => {
		const { createHash } = await import("node:crypto");
		const dir = path.join(root, "scripts");
		fs.mkdirSync(dir, { recursive: true });
		const file = path.join(dir, "task.py");
		const body = "print('ok')\n";
		fs.writeFileSync(file, body);
		const sha256 = `sha256:${createHash("sha256").update(body).digest("hex")}`;
		try {
			await start({
				sandbox: "on",
				scripts: [{ path: fs.realpathSync.native(file), sha256, runner: "python3", runnerFlags: [], allowArgs: false, exactArgs: [] }],
			});
			// Taint the session with a boxed run first.
			const first = call(PY, "sb-taint");
			expect(await toolCall(first)).toBeUndefined();
			await toolResult(result(first));

			// Matching pinned script follows the sandbox (followsBox) without prompting.
			const run1 = call("python3 scripts/task.py", "sb-sc1");
			const ctx1 = mkCtx();
			expect(await toolCall(run1, ctx1)).toBeUndefined();
			expect(ctx1.rendered.length).toBe(0);
			expect(run1.input.command).toStartWith("FAKEBOX ");
			expect(logOf("sb-sc1")[0].box).toMatchObject({ follows: true, from: "script-allow" });
			await toolResult(result(run1));

			// Modified pinned script is NEVER boxed (V10) and shows the [script changed] card.
			fs.writeFileSync(file, "print('changed')\n");
			const run2 = call("python3 scripts/task.py", "sb-sc2");
			const ctx2 = mkCtx({ keys: ["n"] });
			expect((await toolCall(run2, ctx2))?.block).toBe(true);
			expect(ctx2.rendered.length).toBe(1);
			expect(cardText(ctx2)).toContain("[script changed]");
			expect(run2.input.command).toBe("python3 scripts/task.py");
		} finally {
			fs.rmSync(dir, { recursive: true, force: true });
		}
	});

	test("V13: inlineResultTip composes after finishBox wall output and preserves structuredContent", async () => {
		await start();
		overlay = true;
		try {
			// First run hits an overlay-verified wall on package.json, recording needsOutside with kernel evidence.
			const cmd = `${PY}\n# wall-inline-tip`;
			const c1 = call(cmd, "it1");
			expect(await toolCall(c1)).toBeUndefined();
			fs.writeFileSync(path.join(uppers.at(-1) as string, "package.json"), "{}\n");
			await toolResult(result(c1));

			// Second run opens the wall card -> user approves once (`y`) -> re-boxed -> hits another wall on tool_result.
			const c2 = call(cmd, "it2");
			const approve = mkCtx({ keys: ["y"] });
			expect(await toolCall(c2, approve)).toBeUndefined();
			expect(approve.rendered.length).toBe(1);
			expect(c2.input.command).toStartWith("FAKEBOX ");
			fs.writeFileSync(path.join(uppers.at(-1) as string, "Makefile"), "all:\n");
			const resEvent = result(c2, "ok", c2.input, 0);
			const r2 = await toolResult(resEvent);
			const joined = r2?.content?.map((x) => x.text).join("") ?? "";
			const blockedIdx = joined.indexOf("pi-guard sandbox blocked:");
			const tipIdx = joined.indexOf("[pi-guard tip]");
			expect(blockedIdx).toBeGreaterThanOrEqual(0);
			expect(tipIdx).toBeGreaterThan(blockedIdx);
			expect(r2?.structuredContent).toBe(resEvent.structuredContent);
		} finally {
			overlay = false;
			fs.rmSync(path.join(root, "package.json"), { force: true });
			fs.rmSync(path.join(root, "Makefile"), { force: true });
		}
	});
});

describe("SPEC-decidable V28, B28: the classifier sees no answer history", () => {
	test("B28: a command that hit a wall goes to the classifier without the person's past wall answers", async () => {
		const globalDir = path.join(home, ".pi", "agent", "pi-guard");
		const rulesFile = path.join(globalDir, "rules.json");
		const before = fs.existsSync(rulesFile) ? fs.readFileSync(rulesFile, "utf8") : undefined;
		try {
			const env = { root, home, cdpath: false, written: new Set<string>(), worktrees: [], pathDirs: [], trustedDirs: () => [] };
			const rs = new RuleStore({ env: env as never, globalDir, projectFile: path.join(root, ".pi", "pi-guard.json"), trusted: () => true, configFile });
			rs.load();
			rs.recordWallAnswer(root, "makefile", true);
			await start();
			const states: unknown[] = [];
			const classify = (async (_model: unknown, req: { state: unknown }) => {
				states.push(req.state);
				return { stopReason: "stop", answers: { decision: { type: "choice", choice: "ask", probabilities: { allow: 0.4, ask: 0.5, deny: 0.1 } } } };
			}) as unknown as Classify;
			const cmd = `${PY}\ntouch Makefile`;
			const c1 = call(cmd, "b28a");
			await toolCall(c1, mkCtx({ classify }));
			expect(c1.input.command).toStartWith("FAKEBOX ");
			await toolResult(result(c1, `x: ${root}/Makefile: Operation not permitted`));
			const c2 = call(cmd, "b28b");
			await toolCall(c2, mkCtx({ classify }));
			expect(states.length).toBeGreaterThanOrEqual(2);
			expect(JSON.stringify(states.at(-1))).not.toMatch(/user allowed|times, denied/);
			expect(logOf("b28b").find((d) => d.v === 1)?.jev).toBeDefined();
		} finally {
			if (before === undefined) fs.rmSync(rulesFile, { force: true });
			else fs.writeFileSync(rulesFile, before);
			fs.rmSync(path.join(root, "Makefile"), { force: true });
		}
	});
});

describe("T21: refused exec, read and Mach lookup are recorded, never walls", () => {
	const vol = path.join(home, "vol-t21");
	const scratch: Scratch = { mount: vol, dev: fs.statSync(home).dev, writable: path.join(vol, "w"), tmp: path.join(vol, "w/tmp"), cache: path.join(vol, "w/cache"), bin: path.join(vol, "bin") };
	/** The records the fake watch returns, given the mark of the run it watches. */
	let records: (mark: string) => Denial[] = () => [];
	/** The settle time each collect was given. */
	const settles: (number | undefined)[] = [];
	/** startBox wraps before it starts the watch (run.ts): the watch takes the run id the wrap just saw. */
	let lastRunId = "";
	/** Codex review 2, C16: the watch fails to start. */
	let noWatch = false;
	/** Gemini review 2, G2-3: runs inside collect, before the records are returned. */
	let duringCollect = async () => {};
	const watching: BoxBackend = {
		...fake,
		name: "seatbelt",
		wrap(command, cwd, policy, o) {
			lastRunId = o.runId;
			return fake.wrap(command, cwd, policy, o);
		},
		watch: async () => {
			if (noWatch) throw new Error("log stream did not start");
			const mark = markOf(lastRunId);
			return {
				stop() {},
				collect: async (ms?: number) => {
					settles.push(ms);
					await duringCollect();
					return records(mark);
				},
			};
		},
	};
	beforeAll(async () => {
		for (const d of [scratch.tmp, scratch.cache, scratch.bin]) fs.mkdirSync(d, { recursive: true });
		const mod = await import("../extensions/guard.ts");
		mod.createGuard(pi as never, { home, now: () => clock, defer, box: watching, checkpoints: store, scratch: async () => scratch });
	});
	const boxResult = (id: string) => logOf(id).find((d) => d.type === "box-result") as { walls: Wall[]; recorded?: unknown[] } | undefined;

	// T22 (plan Task 13 tests 9, 9b): a failed run's attributed Mach record is a wall; an exit-0 run's is recorded only.
	test("a Mach-lookup denial in a run that exited 0, then the same unit again: boxed again, no card", async () => {
		await start();
		records = (mark) => [{ process: "python3", pid: 1, op: "mach-lookup", path: "com.apple.sysmond", time: Date.now(), mark, kernel: true }];
		const c1 = call(PY, "t21m1");
		expect(await toolCall(c1)).toBeUndefined();
		expect(c1.input.command).toStartWith("FAKEBOX ");
		const res1 = await toolResult(result(c1, "sysmond service not found", c1.input, 0));
		expect(boxResult("t21m1")?.recorded).toEqual([{ op: "mach-lookup", target: "com.apple.sysmond", process: "python3", attributed: true }]);
		expect(boxResult("t21m1")?.walls).toEqual([]);
		expect(res1?.content).toBeUndefined();
		records = () => [];
		const ctx = mkCtx();
		const before = ctx.rendered.length;
		const c2 = call(PY, "t21m2");
		expect(await toolCall(c2, ctx)).toBeUndefined();
		expect(ctx.rendered.length).toBe(before);
		expect(c2.input.command).toStartWith("FAKEBOX ");
		expect(logOf("t21m2").find((d) => d.v === 1)?.stage).toBe("box");
		await toolResult(result(c2));
	});

	test("a refused read in a run that exited 0 is recorded", async () => {
		await start();
		records = (mark) => [{ process: "cat", pid: 2, op: "file-read-data", path: path.join(home, ".ssh/id_x"), time: Date.now(), mark, kernel: true }];
		const c = call(PY, "t21r1");
		await toolCall(c);
		const n = settles.length;
		const res = await toolResult(result(c, "done"));
		expect(boxResult("t21r1")?.recorded).toEqual([{ op: "file-read-data", target: path.join(home, ".ssh/id_x"), process: "cat", attributed: true }]);
		expect(boxResult("t21r1")?.walls).toEqual([]);
		expect(res?.content).toBeUndefined();
		// No wall needs the log: the short wait for the run's own records.
		expect(settles.slice(n)).toEqual([RECORD_SETTLE_MS]);
		records = () => [];
	});

	test("another box's record at the same time is logged unattributed, never as this run's", async () => {
		await start();
		records = (mark) => [
			{ process: "python3", pid: 3, op: "file-write-create", path: "/elsewhere/other", time: Date.now(), mark: "PG-other-run", kernel: true },
			{ process: "python3", pid: 4, op: "file-read-data", path: "/elsewhere/mine", time: Date.now(), mark, kernel: true },
		];
		const c = call(PY, "t21o1");
		await toolCall(c);
		await toolResult(result(c, "done"));
		expect(boxResult("t21o1")?.recorded).toEqual([
			{ op: "file-write-create", target: "/elsewhere/other", process: "python3", attributed: false },
			{ op: "file-read-data", target: "/elsewhere/mine", process: "python3", attributed: true },
		]);
		expect(boxResult("t21o1")?.walls).toEqual([]);
		records = () => [];
	});

	test("a run that needs no log gives its write records to no wall: related programs stay as before", async () => {
		await start();
		// Exit 0, a text wall outside the root (no candidate): today's walls read no log, so touch's refused write must not key touch.
		records = (mark) => [{ process: "touch", pid: 5, op: "file-write-create", path: "/elsewhere/f", time: Date.now(), mark, kernel: true }];
		const c1 = call(`${PY}\ntouch /elsewhere/f`, "t21p1");
		await toolCall(c1);
		await toolResult(result(c1, "touch: /elsewhere/f: Operation not permitted"));
		expect(boxResult("t21p1")?.walls).toEqual([{ kind: "path", path: "/elsewhere/f", op: "write" }]);
		records = () => [];
		const ctx = mkCtx();
		const c2 = call(`${PY.replace("a.txt", "q.txt")}\ntouch b.txt`, "t21p2");
		expect(await toolCall(c2, ctx)).toBeUndefined();
		expect(ctx.rendered.length).toBe(0);
		expect(c2.input.command).toStartWith("FAKEBOX ");
		await toolResult(result(c2));
	});
	test("a boxed call's box-result carries an observed boundary from its recorded denials", async () => {
		await start();
		records = (mark) => [
			{ process: "python3", pid: 6, op: "mach-lookup", path: "com.apple.sysmond", time: Date.now(), mark, kernel: true },
			{ process: "cat", pid: 7, op: "file-read-data", path: path.join(home, ".ssh/id_x"), time: Date.now(), mark, kernel: true },
			{ process: "python3", pid: 8, op: "file-write-create", path: "/elsewhere/other", time: Date.now(), mark: "PG-other-run", kernel: true },
			{ process: "bash", pid: 9, op: "forbidden-exec-sugid", path: "", time: Date.now() },
		];
		const c = call(PY, "t21b1");
		await toolCall(c);
		expect(logOf("t21b1").find((d) => d.v === 1)?.boundary).toBeUndefined();
		const res = await toolResult(result(c, "done"));
		// Review F14: the unmarked setuid record is no crossing of this run; it is counted apart.
		const observed: BoundaryShadow = { confidence: "observed", crossings: [{ kind: "mach", service: "com.apple.sysmond" }, { kind: "never", path: path.join(home, ".ssh/id_x") }], cards: 0, unattributed: 1 };
		expect((boxResult("t21b1") as { boundary?: unknown }).boundary).toEqual(observed);
		expect(logEntries(entries).find((e) => e.toolCallId === "t21b1")?.boundary).toEqual(observed);
		// Log only: no wall, no text for the agent.
		expect(boxResult("t21b1")?.walls).toEqual([]);
		expect(res?.content).toBeUndefined();
		records = () => [];
	});

	test("Codex review 2, C16: a boxed run whose watch failed gets a predicted boundary marked predicted-fallback", async () => {
		const cmd = PY;
		// What the command's parse predicts (it crosses nothing), marked as a fallback for a failed observation.
		const fallback: BoundaryShadow = { confidence: "predicted-fallback", crossings: [], cards: 0 };
		await start();
		// The watch started, its collect failed.
		records = () => {
			throw new Error("log stream died");
		};
		const c1 = call(cmd, "t21f1");
		await toolCall(c1);
		expect(c1.input.command).toStartWith("FAKEBOX ");
		const res = await toolResult(result(c1, "done"));
		expect((boxResult("t21f1") as { boundary?: unknown }).boundary).toEqual(fallback);
		expect(boxResult("t21f1")?.walls).toEqual([]);
		expect(res?.content).toBeUndefined();
		records = () => [];
		// The watch never started.
		await start();
		noWatch = true;
		try {
			const c2 = call(cmd, "t21f2");
			await toolCall(c2);
			expect(c2.input.command).toStartWith("FAKEBOX ");
			await toolResult(result(c2, "done"));
			expect((boxResult("t21f2") as { boundary?: unknown }).boundary).toEqual(fallback);
		} finally {
			noWatch = false;
		}
	});

	test("Gemini review 2, G2-5: a watch whose collect failed logs no recorded list, only the predicted boundary", async () => {
		await start();
		records = () => {
			throw new Error("log stream died");
		};
		const c = call(PY, "t21f3");
		await toolCall(c);
		await toolResult(result(c, "done"));
		const r = boxResult("t21f3") as { recorded?: unknown; boundary?: BoundaryShadow };
		expect(r.boundary?.confidence).toBe("predicted-fallback");
		expect("recorded" in r).toBe(false);
		records = () => [];
	});

	test("Gemini review 2, G2-3: a session reset during collect leaves the new session's boundary, log and monitor alone", async () => {
		const read = (mark: string): Denial[] => [{ process: "cat", pid: 11, op: "file-read-data", path: path.join(root, ".env.g23"), time: Date.now(), mark, kernel: true }];
		await start();
		records = read;
		const old = call(PY, "g23old");
		await toolCall(old);
		const wrote = spyOn(TraceMonitor.prototype, "noteWrote");
		const untrusted = spyOn(TraceMonitor.prototype, "noteUntrusted");
		duringCollect = async () => {
			duringCollect = async () => {};
			await start();
		};
		try {
			// A failed run: its crossing would be carded, and so marked seen.
			await toolResult(result(old, "cat: denied", old.input, 1));
			expect(logOf("g23old")).toEqual([]);
			expect(wrote).not.toHaveBeenCalled();
			expect(untrusted).not.toHaveBeenCalled();
		} finally {
			duringCollect = async () => {};
			wrote.mockRestore();
			untrusted.mockRestore();
		}
		// The new session has not seen the crossing: its first failed run cards it, the next one does not (control).
		for (const [id, cards] of [["g23new1", 1], ["g23new2", 0]] as const) {
			const c = call(PY, id);
			await toolCall(c);
			await toolResult(result(c, "cat: denied", c.input, 1));
			const b = (boxResult(id) as { boundary?: BoundaryShadow }).boundary;
			expect([id, b?.crossings.map((x) => x.kind), b?.cards]).toEqual([id, ["secret"], cards]);
			expect(logOf(id).some((d) => d.type === "run-end")).toBe(true);
		}
		records = () => [];
	});

	test("a boundary that cannot be computed leaves the boxed run's result as it was", async () => {
		await start();
		// A record with no target: the shadow throws on it, the run's result and walls stay as without it.
		records = (mark) => [{ process: "python3", pid: 10, op: "file-read-data", path: undefined as never, time: Date.now(), mark, kernel: true }];
		const c = call(PY, "t21b2");
		await toolCall(c);
		const res = await toolResult(result(c, "done"));
		expect((boxResult("t21b2") as { boundary?: unknown }).boundary).toBeUndefined();
		expect(boxResult("t21b2")?.walls).toEqual([]);
		expect(res?.content).toBeUndefined();
		records = () => [];
	});
});

describe("T21: box cost after host calls", () => {
	const vol = path.join(home, "vol-cost");
	const scratch: Scratch = { mount: vol, dev: fs.statSync(home).dev, writable: path.join(vol, "w"), tmp: path.join(vol, "w/tmp"), cache: path.join(vol, "w/cache"), bin: path.join(vol, "bin") };
	/** The probe's box start: runs the wrapped "true". Tests swap it to hold the probe in its start. */
	let costRun: (cmd: string, signal?: AbortSignal) => Promise<{ code: number | null }> = async () => ({ code: 0 });
	const costed: BoxBackend = { ...fake, name: "seatbelt", watch: async () => ({ stop() {}, collect: async () => [] }) };
	beforeAll(async () => {
		for (const d of [scratch.tmp, scratch.cache, scratch.bin]) fs.mkdirSync(d, { recursive: true });
		// A warm root: the probe skips a root with no checkpoint yet (Gemini review G6), as on a run filtered to this block.
		expect((await store.snapshot([root], "warm")).ok).toBe(true);
		const mod = await import("../extensions/guard.ts");
		mod.createGuard(pi as never, { home, now: () => clock, defer, box: costed, checkpoints: store, scratch: async () => scratch, boxCostRun: (cmd, signal) => costRun(cmd, signal) });
	});
	const costs = () => entries.map((e) => e.data as Record<string, unknown>).filter((d) => d.type === "box-cost");
	/** The probe runs after the result is returned, on real git: wait for its entries (n = 0: a short wait for none). */
	async function settled(n: number) {
		for (let i = 0; i < 200 && costs().length < n; i++) await sleep(25);
		await sleep(n ? 100 : 500);
		return costs();
	}
	const LONG = 30_000;
	const HOST = "cat a.txt";
	const RULES = { sandbox: "on", rules: [HOST, "curl -so b.txt https://example.com"] };
	let walled = 0;
	/**
	 * T22: on Seatbelt an allowed read-only call runs on the host only after a card says yes: when it shares a part with
	 * a call that hit a wall (BoxState.related, G17; Gemini review of P1.2, finding 1). So each session starts with one
	 * boxed call that walls and holds cat a.txt, and host() answers its card yes.
	 */
	async function startWalled() {
		await start(RULES);
		const c = call(`${HOST}; echo x`, `walled${++walled}`);
		expect(await toolCall(c)).toBeUndefined();
		expect(c.input.command).toStartWith("FAKEBOX ");
		await toolResult(result(c, `echo: ${home}/pg-wall/x: Operation not permitted`));
	}
	/** A rule-allowed call on the host (its card answered yes when it has one), run to its result; the result must come back unchanged. */
	async function host(command: string, id: string) {
		const c = call(command, id);
		expect(await toolCall(c, mkCtx({ keys: ["y"] }))).toBeUndefined();
		expect(c.input.command).toBe(command);
		expect(await toolResult(result(c, "a"))).toBeUndefined();
	}

	test("one host call in ten gets a box-cost entry after its result, and every result is returned unchanged", async () => {
		costRun = async () => ({ code: 0 });
		await startWalled();
		for (let i = 1; i <= 10; i++) await host(HOST, `bc${i}`);
		// The first probe ends before the next sampled call; one still running would make that one skip as busy.
		expect((await settled(1)).map((d) => d.toolCallId)).toEqual(["bc10"]);
		for (let i = 11; i <= 20; i++) await host(HOST, `bc${i}`);
		const got = await settled(2);
		expect(got.map((d) => d.toolCallId)).toEqual(["bc10", "bc20"]);
		for (const d of got) expect(d).toMatchObject({ policy: "self-test" });
		for (const d of got) for (const k of ["watchMs", "startMs", "checkpointMs", "changed"]) expect(d[k]).toBeGreaterThanOrEqual(0);
	}, LONG);

	for (const off of ["box off", "off"]) {
		test(`Gemini review 2, G2-6: after /guard ${off}, host calls start no box-cost probe`, async () => {
			costRun = async () => ({ code: 0 });
			await start(RULES);
			// /guard off asks first: this ctx says yes (as in "paused: no boxing and no follow card").
			await commands.get("guard")?.handler(off, { ...mkCtx(), ui: { ...mkCtx().ui, confirm: async () => true }, mode: "rpc" });
			for (let i = 1; i <= 10; i++) await host(HOST, `g26${off.length}-${i}`);
			expect(await settled(0)).toEqual([]);
		}, LONG);
	}

	test("a host call that resets the secret scans never gets the probe; the next eligible call does", async () => {
		costRun = async () => ({ code: 0 });
		await startWalled();
		for (let i = 1; i <= 9; i++) await host(HOST, `rs${i}`);
		await host("curl -so b.txt https://example.com", "rs10");
		expect(await settled(1)).toEqual([]);
		await host(HOST, "rs11");
		expect((await settled(1)).map((d) => d.toolCallId)).toEqual(["rs11"]);
		fs.rmSync(path.join(root, "b.txt"), { force: true });
	}, LONG);

	test("while a boxed run is in flight, the probe skips as busy and the boxed run is not delayed", async () => {
		costRun = async () => ({ code: 0 });
		await startWalled();
		for (let i = 1; i <= 9; i++) await host(HOST, `bz${i}`);
		const boxed = call(PY, "bzbox");
		expect(await toolCall(boxed)).toBeUndefined();
		expect(boxed.input.command).toStartWith("FAKEBOX ");
		await host(HOST, "bz10");
		expect(await settled(1)).toEqual([{ type: "box-cost", toolCallId: "bz10", skipped: "busy" }]);
		await toolResult(result(boxed));
		expect(logOf("bzbox").some((d) => d.type === "box-result")).toBe(true);
	}, LONG);

	test("a boxed call that starts while a probe runs aborts the probe", async () => {
		let inStart!: () => void;
		const started = new Promise<void>((r) => (inStart = r));
		// The probe's box start never ends on its own: only the abort ends the probe.
		costRun = () => (inStart(), new Promise(() => {}));
		await startWalled();
		for (let i = 1; i <= 10; i++) await host(HOST, `ab${i}`);
		await started;
		const boxed = call(PY, "abbox");
		expect(await toolCall(boxed)).toBeUndefined();
		expect(boxed.input.command).toStartWith("FAKEBOX ");
		expect(await settled(1)).toEqual([{ type: "box-cost", toolCallId: "ab10", skipped: "aborted" }]);
		await toolResult(result(boxed));
		costRun = async () => ({ code: 0 });
	}, LONG);

	test("G10: a probe from an old session never logs into the new session", async () => {
		let inStart!: () => void;
		const started = new Promise<void>((r) => (inStart = r));
		costRun = () => (inStart(), new Promise(() => {}));
		await startWalled();
		for (let i = 1; i <= 10; i++) await host(HOST, `og${i}`);
		await started;
		// A new session aborts the probe; its "aborted" result belongs to the old session.
		await start(RULES);
		expect(await settled(0)).toEqual([]);
		costRun = async () => ({ code: 0 });
	}, LONG);

	test("G10: session_shutdown aborts a running probe and logs nothing after it", async () => {
		let inStart!: () => void;
		const started = new Promise<void>((r) => (inStart = r));
		let probeSignal: AbortSignal | undefined;
		costRun = (_cmd, signal) => ((probeSignal = signal), inStart(), new Promise(() => {}));
		await startWalled();
		for (let i = 1; i <= 10; i++) await host(HOST, `sd${i}`);
		await started;
		await handlers.get("session_shutdown")?.({}, mkCtx());
		expect(probeSignal?.aborted).toBe(true);
		expect(await settled(0)).toEqual([]);
		costRun = async () => ({ code: 0 });
	}, LONG);

	test("G10: an appendEntry that throws for the probe's entry is caught", async () => {
		costRun = async () => ({ code: 0 });
		const original = pi.appendEntry;
		let thrown = 0;
		pi.appendEntry = (customType: string, data: unknown) => {
			if ((data as { type?: string }).type === "box-cost") {
				thrown++;
				throw new Error("session closed");
			}
			original(customType, data);
		};
		try {
			await startWalled();
			for (let i = 1; i <= 10; i++) await host(HOST, `ae${i}`);
			for (let i = 0; i < 200 && thrown === 0; i++) await sleep(25);
			await sleep(100);
			expect(thrown).toBeGreaterThanOrEqual(1);
		} finally {
			pi.appendEntry = original;
		}
	}, LONG);

	test("a box-result entry carries policyMs", async () => {
		await start(RULES);
		const c = call(PY, "pms");
		await toolCall(c);
		await toolResult(result(c));
		const br = logOf("pms").find((d) => d.type === "box-result") as { policyMs?: number } | undefined;
		expect(br?.policyMs).toBeGreaterThanOrEqual(0);
	});
});

describe("F7 (review 2026-12-17): a hostile history cannot keep session_start from setting up the box", () => {
	const msg = (message: unknown) => ({ type: "message", message }) as unknown as (typeof entries)[number];
	async function resumeBoxes(history: (typeof entries)[number][], id: string) {
		entries.length = 0;
		entries.push(...history);
		// pi's extension runner catches a handler's throw and goes on, so the call after it shows what session_start set up.
		await start(undefined, mkCtx(), true).catch(() => undefined);
		const c = call(PY, id);
		expect(await toolCall(c, mkCtx())).toBeUndefined();
		expect(c.input.command).toStartWith("FAKEBOX ");
	}

	test("an earlier grep of an overlong path", async () => {
		const long = `/${"a".repeat(300)}/b`;
		await resumeBoxes([
			msg({ role: "assistant", content: [{ type: "toolCall", id: "lg1", name: "grep", arguments: { pattern: "x", path: long } }] }),
			msg({ role: "toolResult", toolCallId: "lg1", content: [{ type: "text", text: "b:1: x" }] }),
		], "f7a");
	});

	test("a log entry whose data is not an object", async () => {
		await resumeBoxes([{ type: "custom", customType: "pi-guard", data: "x" }], "f7c");
	});

	test("a logged crossing of an unknown kind", async () => {
		await resumeBoxes([
			{ type: "custom", customType: "pi-guard", data: { v: 1, toolCallId: "uk1", tool: "bash", stage: "box", decision: "allow", outcome: "allow" } },
			{ type: "custom", customType: "pi-guard", data: { type: "box-result", toolCallId: "uk1", boundary: { confidence: "observed", cards: 1, crossings: [{ kind: "no-such-kind" }] } } },
		], "f7b");
	});
});


// Last in the file: a guard with a seatbelt-named fake (its name can change), so the T22 route applies.
describe("T22 P1.2: on Seatbelt every boxable bash call is boxed first (V34, V18, V24)", () => {
	const vol = path.join(home, "vol-p12");
	const scratch: Scratch = { mount: vol, dev: fs.statSync(home).dev, writable: path.join(vol, "w"), tmp: path.join(vol, "w/tmp"), cache: path.join(vol, "w/cache"), bin: path.join(vol, "bin") };
	let attach: () => Promise<Scratch> = async () => scratch;
	let backendName = "seatbelt";
	const named: BoxBackend = Object.defineProperty({ ...fake }, "name", { get: () => backendName });
	const RULES = { sandbox: "on", rules: ["mkdir -p x", "curl -sI https://example.com", "ask: touch y"] };
	const allowAll = (async () => ({ stopReason: "stop", answers: { decision: { type: "choice", choice: "allow", probabilities: { allow: 0.99, ask: 0.005, deny: 0.005 } } } })) as unknown as Classify;
	const v1 = (id: string) => logOf(id).find((d) => d.v === 1) as { route?: string; box?: { roots?: string[] }; user?: string } | undefined;
	beforeAll(async () => {
		for (const d of [scratch.tmp, scratch.cache, scratch.bin]) fs.mkdirSync(d, { recursive: true });
		expect((await store.snapshot([root], "warm")).ok).toBe(true);
		const mod = await import("../extensions/guard.ts");
		mod.createGuard(pi as never, { home, now: () => clock, defer, box: named, checkpoints: store, scratch: () => attach() });
	});
	const fresh = async () => {
		attach = async () => scratch;
		backendName = "seatbelt";
		return start(RULES);
	};

	test("1: a call a saved allow rule covers is boxed, with no card", async () => {
		await fresh();
		const ctx = mkCtx();
		const c = call("mkdir -p x", "p12-1");
		expect(await toolCall(c, ctx)).toBeUndefined();
		expect(ctx.rendered.length).toBe(0);
		expect(c.input.command).toStartWith("FAKEBOX ");
		expect(v1("p12-1")?.route).toBe("box");
		await toolResult(result(c));
	});

	test("2: a read-only call is boxed with no writable root and no checkpoint", async () => {
		await fresh();
		const snap = spyOn(store, "snapshot");
		try {
			const c = call("cat a.txt", "p12-2");
			expect(await toolCall(c)).toBeUndefined();
			expect(c.input.command).toStartWith("FAKEBOX ");
			expect(v1("p12-2")?.box?.roots).toEqual([]);
			expect(snap).not.toHaveBeenCalled();
			await toolResult(result(c));
		} finally {
			snap.mockRestore();
		}
	});

	test("3: a call the classifier allows is boxed", async () => {
		await fresh();
		const c = call("make", "p12-3");
		expect(await toolCall(c, mkCtx({ classify: allowAll }))).toBeUndefined();
		expect(c.input.command).toStartWith("FAKEBOX ");
		expect(v1("p12-3")).toMatchObject({ route: "box", box: { from: "jev" }, jev: { choice: "allow" } });
		await toolResult(result(c));
	});

	test("4: a rule-allowed call that needs the network keeps the aeb7e07 host route, with no card", async () => {
		await fresh();
		const ctx = mkCtx();
		const c = call("curl -sI https://example.com", "p12-4");
		expect(await toolCall(c, ctx)).toBeUndefined();
		expect(ctx.rendered.length).toBe(0);
		expect(c.input.command).toBe("curl -sI https://example.com");
		expect(v1("p12-4")?.route).toBe("auto");
	});

	test("5, 13: an ask rule's card comes before any run, says a yes runs it in the sandbox, and its yes runs it boxed", async () => {
		await fresh();
		const no = mkCtx({ keys: ["n"] });
		const c0 = call("touch y", "p12-5n");
		expect((await toolCall(c0, no))?.block).toBe(true);
		expect(no.rendered.length).toBe(1);
		expect(cardText(no)).toContain("Approving runs it in the sandbox");
		expect(c0.input.command).toBe("touch y");
		const yes = mkCtx({ keys: ["y"] });
		const c = call("touch y", "p12-5");
		expect(await toolCall(c, yes)).toBeUndefined();
		expect(yes.rendered.length).toBe(1);
		expect(c.input.command).toStartWith("FAKEBOX ");
		expect(v1("p12-5")).toMatchObject({ route: "card", box: { from: "fallback" } });
		await toolResult(result(c));
		fs.rmSync(path.join(root, "y"), { force: true });
	});

	test("13: an unclassified service verb gets its card before any run", async () => {
		await fresh();
		const ctx = mkCtx({ keys: ["n"] });
		const c = call("busctl list", "p12-13");
		expect((await toolCall(c, ctx))?.block).toBe(true);
		expect(ctx.rendered.length).toBe(1);
		expect(c.input.command).toBe("busctl list");
	});

	test("6: an allowed call whose box cannot start gets a card with the reason, never a run without one", async () => {
		await fresh();
		const snap = spyOn(store, "snapshot").mockResolvedValueOnce({ ok: false, why: "too-slow", ms: 2100 });
		try {
			const ctx = mkCtx({ keys: ["n"] });
			const c = call("mkdir -p x", "p12-6");
			expect((await toolCall(c, ctx))?.block).toBe(true);
			expect(ctx.rendered.length).toBe(1);
			expect(cardText(ctx)).toContain("checkpoint too-slow");
			expect(c.input.command).toBe("mkdir -p x");
		} finally {
			snap.mockRestore();
		}
	});

	test("12: an ask rule's yes whose box cannot start is refused with the reason, never run on the host (V38, G21)", async () => {
		await fresh();
		const snap = spyOn(store, "snapshot").mockResolvedValueOnce({ ok: false, why: "too-slow", ms: 2100 });
		try {
			const c = call("touch y", "p12-12");
			const r = await toolCall(c, mkCtx({ keys: ["y"] }));
			expect(r?.block).toBe(true);
			expect(r?.reason).toContain("approved to run in the sandbox");
			expect(r?.reason).toContain("checkpoint too-slow");
			expect(c.input.command).toBe("touch y");
		} finally {
			snap.mockRestore();
		}
	});

	test("8: with a bwrap backend, tests 1-3 keep the host route (Linux unchanged)", async () => {
		await fresh();
		backendName = "bwrap";
		await start(RULES);
		const c1 = call("mkdir -p x", "p12-8a");
		expect(await toolCall(c1)).toBeUndefined();
		expect(c1.input.command).toBe("mkdir -p x");
		const c2 = call("cat a.txt", "p12-8b");
		expect(await toolCall(c2)).toBeUndefined();
		expect(c2.input.command).toBe("cat a.txt");
		const c3 = call("make", "p12-8c");
		expect(await toolCall(c3, mkCtx({ classify: allowAll }))).toBeUndefined();
		expect(c3.input.command).toBe("make");
		backendName = "seatbelt";
	});

	test("9: /guard off keeps the aeb7e07 route", async () => {
		await fresh();
		await commands.get("guard")?.handler("off", { ...mkCtx(), ui: { ...mkCtx().ui, confirm: async () => true }, mode: "rpc" });
		const c = call("mkdir -p x", "p12-9");
		expect(await toolCall(c)).toBeUndefined();
		expect(c.input.command).toBe("mkdir -p x");
	});

	test("10: a boxed allowed call that walls outside every root: the same call next takes today's card, and its yes runs on the host", async () => {
		await fresh();
		const c = call("mkdir -p x", "p12-10a");
		expect(await toolCall(c)).toBeUndefined();
		expect(c.input.command).toStartWith("FAKEBOX ");
		// A path outside every root that an answer may open (a system dir is told, never today's card: G-P1.3-2).
		await toolResult(result(c, `mkdir: ${home}/pg-p12/x: Operation not permitted`, c.input, 1));
		const ctx = mkCtx({ keys: ["y"] });
		const c2 = call("mkdir -p x", "p12-10b");
		expect(await toolCall(c2, ctx)).toBeUndefined();
		expect(ctx.rendered.length).toBe(1);
		expect(cardText(ctx)).toContain("hit a wall in the sandbox before");
		expect(c2.input.command).toBe("mkdir -p x");
	});

	test("11: a box that does not work this session (self-test failed, /guard box off) keeps the aeb7e07 route; no card says it runs boxed (G21)", async () => {
		selfOk = false;
		try {
			await fresh();
			const c = call("mkdir -p x", "p12-11a");
			const ctx = mkCtx();
			expect(await toolCall(c, ctx)).toBeUndefined();
			expect(c.input.command).toBe("mkdir -p x");
			expect(ctx.rendered.length).toBe(0);
			const no = mkCtx({ keys: ["n"] });
			expect((await toolCall(call("touch y", "p12-11b"), no))?.block).toBe(true);
			expect(cardText(no)).not.toContain("Approving runs it in the sandbox");
		} finally {
			selfOk = true;
		}
		await fresh();
		await commands.get("guard")?.handler("box off", mkCtx());
		const c = call("mkdir -p x", "p12-11c");
		expect(await toolCall(c)).toBeUndefined();
		expect(c.input.command).toBe("mkdir -p x");
	});


	test("Task 7: the file tools read the Boundary: an edit in the session folder needs no card; in a worktree made since, or outside a repo, it gets one (G12)", async () => {
		await fresh();
		const edit = (p: string, id: string, ctx = mkCtx({ keys: ["n"] })) => handlers.get("tool_call")?.({ toolName: "edit", toolCallId: id, input: { path: p, edits: [{ oldText: "a", newText: "b" }] } }, ctx) as Promise<Blocked>;
		const inside = mkCtx({ keys: ["n"] });
		expect(await edit(path.join(root, "a.txt"), "p12-e1", inside)).toBeUndefined();
		expect(inside.rendered.length).toBe(0);
		const later = path.join(home, "p12-late-wt");
		execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "x"], { cwd: root });
		execFileSync("git", ["worktree", "add", "-q", "--detach", later], { cwd: root });
		try {
			// The monitor sees the git worktree call; under a Boundary it does not widen the folders.
			const wc = call(`git worktree add --detach ${later}`, "p12-e2");
			await toolCall(wc);
			await toolResult(result(wc));
			fs.writeFileSync(path.join(later, "n.txt"), "a\n");
			const outside = mkCtx({ keys: ["n"] });
			expect((await edit(path.join(later, "n.txt"), "p12-e3", outside))?.block).toBe(true);
			expect(outside.rendered.length).toBe(1);
			// A boxed write there walls: the run's policy has no root in it.
			const bw = call(`touch ${path.join(later, "m.txt")}`, "p12-e4");
			await toolCall(bw, mkCtx({ classify: allowAll }));
			// It waits for the allowed edit above, still in flight: the wrapper is there all the same.
			expect(bw.input.command).toContain("FAKEBOX ");
			expect(policies.at(-1)?.roots).not.toContain(fs.realpathSync(later));
		} finally {
			execFileSync("git", ["worktree", "remove", "--force", later], { cwd: root });
		}
		await start(RULES, mkCtx({ cwd: umb }));
		const noRepo = mkCtx({ keys: ["n"], cwd: umb });
		fs.writeFileSync(path.join(umb, "u.txt"), "a\n");
		expect((await edit(path.join(umb, "u.txt"), "p12-e5", noRepo))?.block).toBe(true);
		expect(noRepo.rendered.length).toBe(1);
	});

	test("Gemini review of P1.2, finding 1 (V34): an allowed read-only call related to one that walled gets a card, never a host run with none", async () => {
		await fresh();
		const c = call("cat a.txt; echo x", "p12-g1a");
		expect(await toolCall(c)).toBeUndefined();
		expect(c.input.command).toStartWith("FAKEBOX ");
		await toolResult(result(c, `echo: ${home}/pg-g1/x: Operation not permitted`));
		const no = mkCtx({ keys: ["n"] });
		const c2 = call("cat a.txt", "p12-g1b");
		expect((await toolCall(c2, no))?.block).toBe(true);
		expect(no.rendered.length).toBe(1);
		expect(c2.input.command).toBe("cat a.txt");
		// bwrap keeps the aeb7e07 route: the related read-only call runs on the host with no card (Linux unchanged).
		await fresh();
		backendName = "bwrap";
		const b = call("python3 - <<'PY'\nprint(1)\nPY", "p12-g1c");
		expect(await toolCall(b)).toBeUndefined();
		expect(b.input.command).toStartWith("FAKEBOX ");
		await toolResult(result(b, "python3: /etc/pg-g1: Operation not permitted"));
		const c3 = call("cat a.txt", "p12-g1d");
		const quiet = mkCtx();
		expect(await toolCall(c3, quiet)).toBeUndefined();
		expect(quiet.rendered.length).toBe(0);
		expect(c3.input.command).toBe("cat a.txt");
	});

	test("plan Task 13 test 12 (Linux unchanged): with a bwrap backend a walled run shows no card at its result; the retry gets today's card", async () => {
		await fresh();
		backendName = "bwrap";
		await start(RULES);
		const c = call("python3 - <<'PY'\nprint(1)\nPY", "p12-t12a");
		expect(await toolCall(c)).toBeUndefined();
		expect(c.input.command).toStartWith("FAKEBOX ");
		const at = mkCtx();
		await toolResult(result(c, `python3: ${home}/pg-t12/x: Operation not permitted`, c.input, 1), at);
		expect(at.rendered.length).toBe(0);
		const again = call("python3 - <<'PY'\nprint(1)\nPY", "p12-t12b");
		const ctx2 = mkCtx({ keys: ["n"] });
		await toolCall(again, ctx2);
		expect(ctx2.rendered.length).toBe(1);
		backendName = "seatbelt";
	});

	test("main-thread decision 2 (Gemini review of P1.2, finding 5): a boxed git status that cannot read hidden *.pem fixtures records reads, and the next one is boxed again with no card", async () => {
		await fresh();
		const saved = named.walls;
		named.walls = seatbeltWalls;
		try {
			// The lines git printed in a Seatbelt box that refused *.pem and *.p12 reads (git 2.x, macOS 27).
			const out = "tests/fixtures/bar.p12: Operation not permitted\ntests/fixtures/foo.pem: Operation not permitted\nOn branch main\nnothing to commit, working tree clean";
			const c = call("git status", "p12-g5a");
			expect(await toolCall(c)).toBeUndefined();
			expect(c.input.command).toStartWith("FAKEBOX ");
			await toolResult(result(c, out));
			const walls = (logOf("p12-g5a").find((x) => x.type === "box-result") as { walls?: Wall[] } | undefined)?.walls ?? [];
			expect(walls.length).toBe(2);
			for (const w of walls) expect(w).toMatchObject({ kind: "path", op: "read" });
			const quiet = mkCtx();
			const c2 = call("git status", "p12-g5b");
			expect(await toolCall(c2, quiet)).toBeUndefined();
			expect(quiet.rendered.length).toBe(0);
			expect(c2.input.command).toStartWith("FAKEBOX ");
			// A run that failed on a refused read keeps the aeb7e07 rule (I.wall: a card only when the run failed).
			await toolResult(result(c2, out, c2.input, 1));
			const no = mkCtx({ keys: ["n"] });
			expect((await toolCall(call("git status", "p12-g5c"), no))?.block).toBe(true);
			expect(cardText(no)).toContain("hit a wall in the sandbox before");
		} finally {
			named.walls = saved;
		}
	});

	test("Gemini review of P1.2, finding 14: without a TUI the ask rule's card also says a yes runs it in the sandbox", async () => {
		await fresh();
		const prompts: string[] = [];
		const base = mkCtx();
		const rpc = { ...base, mode: "rpc", ui: { ...base.ui, select: async (p: string) => (prompts.push(p), "Deny") } };
		expect((await toolCall(call("touch y", "p12-g14"), rpc as never))?.block).toBe(true);
		expect(prompts.length).toBe(1);
		expect(prompts[0]).toContain("Approving runs it in the sandbox.");
	});

	test("Gemini review of P1.2, finding 6: a new env mid-session (ctx.cwd changed) keeps the session's folders", async () => {
		await fresh();
		fs.writeFileSync(path.join(umb, "g6.txt"), "a\n");
		const moved = mkCtx({ keys: ["n"], cwd: umb });
		const r = (await handlers.get("tool_call")?.({ toolName: "edit", toolCallId: "p12-g6", input: { path: path.join(umb, "g6.txt"), edits: [{ oldText: "a", newText: "b" }] } }, moved)) as Blocked;
		expect(r?.block).toBe(true);
		expect(moved.rendered.length).toBe(1);
	});

	test("P1.1 review finding 2: a scratch attach of an old session changes nothing of the new one", async () => {
		let late!: (e: Error) => void;
		attach = () => new Promise<Scratch>((_, reject) => (late = reject));
		backendName = "seatbelt";
		await start(RULES);
		attach = async () => scratch;
		await start(RULES);
		late(new Error("old session's volume"));
		await sleep(20);
		const c = call("mkdir -p x", "p12-gen1");
		expect(await toolCall(c)).toBeUndefined();
		expect(c.input.command).toStartWith("FAKEBOX ");
		await toolResult(result(c));
	});

	test("P1.1 review finding 2: a self-test of an old session changes nothing of the new one", async () => {
		let release!: () => void;
		const held = new Promise<void>((r) => (release = r));
		const real = fake.selfTest;
		let first = true;
		named.selfTest = async (p, d) => {
			if (first) {
				first = false;
				await held;
				return { ok: false, detail: "old session's self-test" };
			}
			return real(p, d);
		};
		try {
			await fresh();
			await fresh();
			release();
			await sleep(20);
			const c = call("mkdir -p x", "p12-gen2");
			expect(await toolCall(c)).toBeUndefined();
			expect(c.input.command).toStartWith("FAKEBOX ");
			await toolResult(result(c));
		} finally {
			named.selfTest = real;
		}
	});

	test("P1.1 review finding 2: a /guard off answered after a new session started does not pause it", async () => {
		await fresh();
		let answer!: (v: boolean) => void;
		const ctx = { ...mkCtx(), ui: { ...mkCtx().ui, confirm: () => new Promise<boolean>((r) => (answer = r)) }, mode: "rpc" };
		const off = commands.get("guard")?.handler("off", ctx);
		await sleep(5);
		await fresh();
		answer(true);
		await off;
		const c = call("mkdir -p x", "p12-gen3");
		expect(await toolCall(c)).toBeUndefined();
		expect(c.input.command).toStartWith("FAKEBOX ");
		await toolResult(result(c));
	});
});

describe("T22: the wall card at the walled run's tool_result (I.wall, V19, V20, V33, V38, B26, B27)", () => {
	const vol = path.join(home, "vol-t22");
	const scratch: Scratch = { mount: vol, dev: fs.statSync(home).dev, writable: path.join(vol, "w"), tmp: path.join(vol, "w/tmp"), cache: path.join(vol, "w/cache"), bin: path.join(vol, "bin") };
	/** Records the watch returns per run, by the run's mark: what the kernel refused. */
	let records: (mark: string) => Denial[] = () => [];
	let lastRunId = "";
	/** Gemini review of P1.3: read walls with the real Seatbelt reader (a write under a hidden path reads as op "read"). */
	let realWalls = false;
	/** The kernel watch fails: no records at all. */
	let watchFails = false;
	const box22: BoxBackend = {
		...fake,
		name: "seatbelt",
		wrap(command, cwd, policy, o) {
			lastRunId = o.runId;
			return fake.wrap(command, cwd, policy, o);
		},
		walls: (output, policy) => (realWalls ? seatbeltWalls(output, policy) : fake.walls(output, policy)),
		watch: async () => {
			const mark = markOf(lastRunId);
			return {
				stop() {},
				collect: async () => {
					if (watchFails) throw new Error("log stream lost");
					return records(mark);
				},
			};
		},
	};
	beforeAll(async () => {
		for (const d of [scratch.tmp, scratch.cache, scratch.bin]) fs.mkdirSync(d, { recursive: true });
		const mod = await import("../extensions/guard.ts");
		mod.createGuard(pi as never, { home, now: () => clock, defer, box: box22, checkpoints: store, scratch: async () => scratch, cardTimeoutMs: 40 });
	});
	const gh = path.join(root, ".scratch/t69/control/.github");
	const GH = "mkdir -p .scratch/t69/control/.github";
	const vm = path.join(home, ".tart/vms/mac_jr");
	const write = (target: string, mark: string, process = "mkdir"): Denial => ({ process, pid: 1, op: "file-write-create", path: target, time: Date.now(), mark, kernel: true });
	const refusedOut = (...ps: string[]) => ps.map((p) => `mkdir: ${p}: Operation not permitted`).join("\n");
	/** One walled boxed run of command, answered with keys at its result; its result text and the context. */
	async function walled(command: string, id: string, targets: string[], keys: string[], o: { hasUI?: boolean; exit?: number } = {}) {
		records = (mark) => targets.map((t) => write(t, mark));
		const c = call(command, id);
		expect(await toolCall(c)).toBeUndefined();
		expect(c.input.command).toStartWith("FAKEBOX ");
		const ctx = { ...mkCtx({ keys }), hasUI: o.hasUI ?? true };
		const res = await toolResult(result(c, refusedOut(...targets), c.input, o.exit ?? 1), ctx);
		records = () => [];
		return { text: res?.content?.map((b) => b.text).join("") ?? "", ctx };
	}
	const cardsOf = (id: string) => (logOf(id).find((d) => d.type === "wall-card") as { cards: { key: string; answer: string; wallCardMs?: number }[] } | undefined)?.cards;

	test("1, 2: one card naming the exact path, No / Once / This session; session: the retry and another command are boxed with it writable, no card", async () => {
		await start();
		const { text, ctx } = await walled(GH, "w1", [gh], ["s"]);
		expect(ctx.rendered.length).toBe(1);
		const card = cardText(ctx);
		expect(card).toContain(".scratch/t69/control/.github");
		for (const b of ["Once", "This session", "No"]) expect(card).toContain(b);
		expect(card).not.toContain("Always");
		expect(text).toContain(`refused a write to ${gh}`);
		expect(text).toContain("for this session");
		expect(text).toContain("run the command again");
		expect(cardsOf("w1")).toEqual([expect.objectContaining({ key: `protected:${gh}`, answer: "session" })]);
		for (const [cmd, id] of [[GH, "w1b"], ["mkdir -p .scratch/t69/control/.github/workflows && touch .scratch/t69/control/.github/x", "w1c"]]) {
			const ctx2 = mkCtx();
			const c = call(cmd, id);
			expect(await toolCall(c, ctx2)).toBeUndefined();
			expect(ctx2.rendered.length).toBe(0);
			expect(c.input.command).toStartWith("FAKEBOX ");
			expect(policies.at(-1)?.allowExact).toContain(gh);
			await toolResult(result(c));
		}
	});

	test("B27: a folder outside the session offers the folder holding it and one step wider; session adds it, never checkpointed", async () => {
		await start();
		const { text, ctx } = await walled("tart get mac_jr", "w2", [path.join(vm, "config.json")], ["s"]);
		expect(ctx.rendered.length).toBe(1);
		// The card wraps long paths: compare without the breaks.
		expect(cardText(ctx).replace(/\s/g, "")).toContain(`(orthewider${path.join(home, ".tart/vms")})`);
		expect(text).toContain(`the folder ${vm} for this session`);
		const c = call(PY, "w2b");
		expect(await toolCall(c)).toBeUndefined();
		expect(policies.at(-1)?.roots).toContain(vm);
		expect(policies.at(-1)?.checkpointRoots).not.toContain(vm);
		await toolResult(result(c));
	});

	test("Once: the next boxed run gets it, whatever its text; the one after does not", async () => {
		await start();
		await walled(GH, "w3", [gh], ["y"]);
		// A trimmed retry (B26): another text, still the next boxed run.
		const c1 = call("touch .scratch/t69/control/.github/x", "w3b");
		await toolCall(c1);
		expect(policies.at(-1)?.allowExact).toContain(gh);
		await toolResult(result(c1));
		const c2 = call("touch .scratch/t69/control/.github/y", "w3c");
		await toolCall(c2);
		expect(policies.at(-1)?.allowExact).not.toContain(gh);
		await toolResult(result(c2));
	});

	test("3: No: the agent is told the person refused; a later wall on it shows no card and stays refused", async () => {
		await start();
		const first = await walled(GH, "w4", [gh], ["n"]);
		expect(first.text).toContain("The person refused");
		const again = await walled(GH, "w4b", [gh], ["s"]);
		expect(again.ctx.rendered.length).toBe(0);
		expect(again.text).toContain("refused");
		expect(cardsOf("w4b")).toEqual([expect.objectContaining({ answer: "refused-before" })]);
	});

	test("4: no answer in time: the card closes as waiting (not a refusal); the next wall shows it again", async () => {
		await start();
		const first = await walled(GH, "w5", [gh], []);
		expect(first.ctx.rendered.length).toBe(1);
		expect(first.text).toContain("waiting for the person, not a refusal");
		const again = await walled(GH, "w5b", [gh], []);
		expect(again.ctx.rendered.length).toBe(1);
	});

	test("5, 15: Esc while the card is open after the run ended: the card closes, nothing is granted, the run is logged ran", async () => {
		await start();
		records = (mark) => [write(gh, mark)];
		const c = call(GH, "w6");
		await toolCall(c);
		const ac = new AbortController();
		const ctx = { ...mkCtx({ keys: [] }), signal: ac.signal } as unknown as ReturnType<typeof mkCtx>;
		setTimeout(() => ac.abort(), 5);
		const res = await toolResult(result(c, refusedOut(gh), c.input, 1), ctx);
		records = () => [];
		expect(res?.content?.map((b) => b.text).join("")).toContain("nothing was allowed");
		expect(logOf("w6").find((d) => d.type === "run-end")).toMatchObject({ status: "ran" });
		const next = call("echo x", "w6b");
		await toolCall(next);
		expect(policies.at(-1)?.allowExact).not.toContain(gh);
		await toolResult(result(next));
	});

	test("6: several refused things in one run: one card each, in turn, at most 3; the rest are told", async () => {
		await start();
		const ps = ["a", "b", "c", "d"].map((n) => path.join(home, `ext-${n}`, "x"));
		const { text, ctx } = await walled("make all", "w7", ps, ["n", "n", "n"]);
		expect(ctx.rendered.length).toBe(3);
		expect(text).toContain("More than 3 refused things");
		expect(cardsOf("w7")?.map((c) => c.answer)).toEqual(["no", "no", "no", "over-cap"]);
	});

	test("7: two walled calls in one batch: their cards queue, never two open at once", async () => {
		await start();
		let open = 0;
		let most = 0;
		const slow = (keys: string[]) => {
			const ctx = mkCtx({ keys: [] });
			ctx.ui.custom = ((factory: (tui: unknown, theme: unknown, kb: unknown, done: (r: unknown) => void) => Comp) =>
				new Promise((resolve) => {
					open++;
					most = Math.max(most, open);
					const comp = factory({ requestRender: () => {} }, theme, {}, (r) => {
						open--;
						resolve(r);
					});
					setTimeout(() => {
						clock += 1000;
						for (const k of keys) {
							comp.handleInput(k);
							clock += KEY_SETTLE_MS;
							for (const run of [...held]) run();
						}
					}, 10);
				})) as never;
			return ctx;
		};
		const a = path.join(home, "batch-a", "x");
		const b = path.join(home, "batch-b", "x");
		records = (mark) => [write(lastRunId && mark.endsWith(lastRunId) ? b : a, mark)];
		const c1 = call("touch ~/batch-a/x", "w8a");
		await toolCall(c1);
		const m1 = markOf(lastRunId);
		const c2 = call("touch ~/batch-b/x", "w8b");
		await toolCall(c2);
		records = (mark) => [write(mark === m1 ? a : b, mark)];
		// c2 waits on c1 (one batch): c1's result releases it before c1's card is answered, then c2's card queues behind.
		const first = toolResult(result(c1, refusedOut(a), c1.input, 1), slow(["n"]));
		const go = /'([^']+\.go)'/.exec(c2.input.command)?.[1] as string;
		for (let i = 0; i < 200 && !fs.existsSync(go); i++) await sleep(10);
		await Promise.all([first, toolResult(result(c2, refusedOut(b), c2.input, 1), slow(["n"]))]);
		records = () => [];
		expect(most).toBe(1);
		expect(cardsOf("w8a")?.length).toBe(1);
		expect(cardsOf("w8b")?.length).toBe(1);
	});

	test("8: a never-list write is told, no card; the retry is boxed again, never the host route", async () => {
		await start();
		const probe = path.join(home, ".ssh/pg-live-probe");
		// A command that names no path a hard rule reads: the box refuses it by the kernel's record.
		const { text, ctx } = await walled("python3 probe.py", "w9", [probe], ["y"]);
		expect(ctx.rendered.length).toBe(0);
		expect(text).toContain("never list: ~/.ssh");
		const c = call("python3 probe.py", "w9b");
		const ctx2 = mkCtx();
		expect(await toolCall(c, ctx2)).toBeUndefined();
		expect(ctx2.rendered.length).toBe(0);
		expect(c.input.command).toStartWith("FAKEBOX ");
		await toolResult(result(c));
	});

	test("9a: a write wall another run's record names (unattributed): today's route, the same command gets today's card", async () => {
		await start();
		const p = path.join(home, "other-run", "x");
		records = () => [{ ...write(p, "PG-someone-else") }];
		const c = call("touch ~/other-run/x", "w10");
		await toolCall(c);
		const ctx = mkCtx();
		await toolResult(result(c, refusedOut(p), c.input, 1), ctx);
		records = () => [];
		expect(ctx.rendered.length).toBe(0);
		const again = call("touch ~/other-run/x", "w10b");
		const ctx2 = mkCtx();
		await toolCall(again, ctx2);
		expect(ctx2.rendered.length).toBe(1);
		expect(again.input.command).toBe("touch ~/other-run/x");
	});

	test("10: a network wall keeps today's retry card", async () => {
		await start();
		const c = call("python3 fetch.py", "w11");
		await toolCall(c);
		const ctx = mkCtx();
		await toolResult(result(c, "curl: (6) Could not resolve host: x.io", c.input, 6), ctx);
		expect(ctx.rendered.length).toBe(0);
		const again = call("python3 fetch.py", "w11b");
		const ctx2 = mkCtx();
		await toolCall(again, ctx2);
		expect(ctx2.rendered.length).toBe(1);
	});

	test("11: with no UI the agent is told the call needs a person and none is present; nothing is granted", async () => {
		await start();
		const { text } = await walled(GH, "w12", [gh], [], { hasUI: false });
		expect(text).toContain("needs a person and none is present");
		const c = call("echo x", "w12b");
		await toolCall(c);
		expect(policies.at(-1)?.allowExact).not.toContain(gh);
		await toolResult(result(c));
	});

	test("13: a wall-card entry under the call's id, merged into its LogEntry with wallCardMs", async () => {
		await start();
		await walled(GH, "w13", [gh], ["y"]);
		const merged = logEntries(entries).find((x) => x.toolCallId === "w13");
		expect(merged?.cards).toEqual([expect.objectContaining({ key: `protected:${gh}`, answer: "once", wallCardMs: expect.any(Number), askMs: expect.any(Number) })]);
	});

	test("14: a batch sibling waiting on its go-file is released before the first call's card is answered", async () => {
		await start();
		records = (mark) => [write(gh, mark)];
		const c1 = call(GH, "w14a");
		await toolCall(c1);
		records = () => [];
		const c2 = call("echo sibling", "w14b");
		await toolCall(c2);
		const go = /'([^']+\.go)'/.exec(c2.input.command)?.[1];
		expect(go).toBeDefined();
		records = (mark) => [write(gh, mark)];
		const pending = toolResult(result(c1, refusedOut(gh), c1.input, 1), mkCtx({ keys: [] }));
		for (let i = 0; i < 200 && !fs.existsSync(go as string); i++) await sleep(5);
		expect(fs.existsSync(go as string)).toBe(true);
		// The card is still open (it closes after cardTimeoutMs, 40 ms): the release came first.
		expect(logOf("w14a").find((d) => d.type === "wall-card")).toBeUndefined();
		await pending;
		records = () => [];
		await toolResult(result(c2));
	});

	describe("Gemini review of P1.3", () => {
		const textOf = (r: { content?: { text: string }[] } | undefined) => r?.content?.map((b) => b.text).join("") ?? "";
		/** The same command again: boxed, with no card (never the host route). */
		async function boxedAgain(command: string, id: string) {
			const c = call(command, id);
			const ctx = mkCtx();
			expect(await toolCall(c, ctx)).toBeUndefined();
			expect(ctx.rendered.length).toBe(0);
			expect(c.input.command).toStartWith("FAKEBOX ");
			await toolResult(result(c));
		}

		test("G-P1.3-1 (V32): another run's record of an in-repo Makefile in this run's window is no evidence: the retry's card never grants it in the box", async () => {
			await start();
			const mk = path.join(root, "Makefile");
			records = () => [write(mk, "PG-someone-else")];
			const c = call("make gen", "g1a");
			await toolCall(c);
			await toolResult(result(c, `make: ${mk}: Operation not permitted`, c.input, 2), mkCtx());
			records = () => [];
			const c2 = call("make gen", "g1b");
			const ctx2 = mkCtx({ keys: ["y"] });
			expect(await toolCall(c2, ctx2)).toBeUndefined();
			expect(ctx2.rendered.length).toBe(1);
			// Today's card: a yes runs it as at aeb7e07, never a box with the Makefile writable on that record's word.
			expect(c2.input.command).toBe("make gen");
			expect(policies.at(-1)?.allowExact ?? []).not.toContain(mk);
		});

		test("G-P1.3-2 (V37): a never-list write that Seatbelt's output reading calls a read is told, no card; the retry is boxed, never the host route", async () => {
			await start();
			realWalls = true;
			try {
				const probe = path.join(home, ".ssh/pg-live-probe");
				const { text, ctx } = await walled("python3 probe.py", "g2a", [probe], ["y"]);
				expect(ctx.rendered.length).toBe(0);
				expect(text).toContain("never list: ~/.ssh");
				await boxedAgain("python3 probe.py", "g2b");
			} finally {
				realWalls = false;
			}
		});

		test("G-P1.3-2: with no kernel records (the watch failed), a never-list wall is still told and never sent to the host route", async () => {
			await start();
			watchFails = true;
			try {
				const z = path.join(home, ".zshrc");
				const c = call("python3 setup.py", "g2c");
				await toolCall(c);
				const res = await toolResult(result(c, `python3: ${z}: Operation not permitted`, c.input, 1), mkCtx());
				expect(textOf(res)).toContain("never list: ~/.zshrc");
			} finally {
				watchFails = false;
			}
			await boxedAgain("python3 setup.py", "g2d");
		});

		test("G-P1.3-2 (V38): a failed run's attributed never-list write that no output line names is still told", async () => {
			await start();
			const z = path.join(home, ".zshrc");
			records = (mark) => [write(z, mark, "python3")];
			const c = call("python3 setup.py", "g2e");
			await toolCall(c);
			const res = await toolResult(result(c, "setup failed", c.input, 1), mkCtx());
			records = () => [];
			expect(textOf(res)).toContain("never list: ~/.zshrc");
		});

		test("G-P1.3-8 (V37): a failed run's refused read of a never-read file is told; its retry is boxed again, never the host route", async () => {
			await start();
			realWalls = true;
			try {
				const key = path.join(home, ".ssh/id_ed25519");
				records = (mark) => [{ ...write(key, mark, "python3"), op: "file-read-data" }];
				const c = call("python3 read_key.py", "g8a");
				await toolCall(c);
				const res = await toolResult(result(c, `cat: ${key}: Operation not permitted`, c.input, 1), mkCtx());
				records = () => [];
				expect(textOf(res)).toContain("never list: ~/.ssh");
				await boxedAgain("python3 read_key.py", "g8b");
			} finally {
				realWalls = false;
			}
		});

		test("G-P1.3-8, plan Task 13 test 9 (V32, V38): a failed run's attributed Mach lookup is told as a wall, and its retry takes today's card", async () => {
			await start();
			records = (mark) => [{ process: "python3", pid: 1, op: "mach-lookup", path: "com.apple.sysmond", time: Date.now(), mark, kernel: true }];
			const c = call("python3 ps.py", "g9a");
			await toolCall(c);
			const res = await toolResult(result(c, "sysmond service not found", c.input, 3), mkCtx());
			records = () => [];
			expect(textOf(res)).toContain("mach-lookup com.apple.sysmond");
			const again = call("python3 ps.py", "g9b");
			const ctx2 = mkCtx();
			await toolCall(again, ctx2);
			expect(ctx2.rendered.length).toBe(1);
		});

		test("G-P1.3-3 (B27, F4): after a session answer for a VM folder, tart list (read-only) runs in a box that holds it, unchecked", async () => {
			await start();
			await walled("tart get mac_jr", "g3a", [path.join(vm, "config.json")], ["s"]);
			const c = call("tart list", "g3b");
			expect(await toolCall(c)).toBeUndefined();
			expect(c.input.command).toStartWith("FAKEBOX ");
			expect(policies.at(-1)?.roots).toContain(vm);
			expect(policies.at(-1)?.checkpointRoots ?? []).not.toContain(vm);
			await toolResult(result(c));
		});

		test("G-P1.3-3, 11 (V20): a once answer goes to the next boxed run also when it is read-only, and to no later one", async () => {
			await start();
			await walled(GH, "g3c", [gh], ["y"]);
			const c1 = call("cat a.txt", "g3d");
			await toolCall(c1);
			expect(policies.at(-1)?.allowExact).toContain(gh);
			// The exact path is written only with its folder's checkpoint, also from a read-only run.
			expect(policies.at(-1)?.checkpointRoots).toContain(root);
			await toolResult(result(c1));
			const c2 = call("touch .scratch/t69/control/.github/y", "g3e");
			await toolCall(c2);
			expect(policies.at(-1)?.allowExact).not.toContain(gh);
			await toolResult(result(c2));
		});

		test("G-P1.3-4 (V33, V34): two refused files in one folder outside the session: one card; after This session the retry is boxed with no card", async () => {
			await start();
			const d = path.join(home, "two-in-one");
			const { ctx } = await walled("make two", "g4a", [path.join(d, "a"), path.join(d, "b")], ["s"]);
			expect(ctx.rendered.length).toBe(1);
			await boxedAgain("make two", "g4b");
		});

		test("G-P1.3-5 (V33, V38): a batch sibling walled on a folder its sibling's card just allowed is told to run again; its retry is boxed with no card", async () => {
			await start();
			const d = path.join(home, "batch-shared");
			const [a, bb] = [path.join(d, "a"), path.join(d, "b")];
			const c1 = call("touch ~/batch-shared/a", "g5a");
			await toolCall(c1);
			const m1 = markOf(lastRunId);
			const c2 = call("touch ~/batch-shared/b", "g5b");
			await toolCall(c2);
			records = (mark) => [write(mark === m1 ? a : bb, mark)];
			await toolResult(result(c1, refusedOut(a), c1.input, 1), mkCtx({ keys: ["s"] }));
			const res2 = await toolResult(result(c2, refusedOut(bb), c2.input, 1), mkCtx({ keys: [] }));
			records = () => [];
			expect(textOf(res2)).toContain("run the command again");
			await boxedAgain("touch ~/batch-shared/b", "g5c");
		});

		test("G-P1.3-15 (V33): a wider folder answered for the session covers its sibling's card in the same run; a refused folder is never inside a wider offer", async () => {
			await start();
			const vms = path.join(home, "vms15");
			const first = await walled("make vms", "g15a", [path.join(vms, "a/x"), path.join(vms, "b/y")], ["w"]);
			expect(first.ctx.rendered.length).toBe(1);
			expect(first.text).toContain("for this session already");
			await start();
			await walled("make a", "g15b", [path.join(vms, "a/x")], ["n"]);
			const second = await walled("make b", "g15c", [path.join(vms, "b/y")], ["n"]);
			expect(second.ctx.rendered.length).toBe(1);
			expect(cardText(second.ctx).replace(/\s/g, "")).not.toContain("orthewider");
		});

		test("G-P1.3-7: a new session without the box keeps no folder the last session answered", async () => {
			await start();
			await walled("tart get mac_jr", "g7a", [path.join(vm, "config.json")], ["s"]);
			await start({ rules: [] });
			// The new session's boundary (its first entry) holds no folder of the last session's answers.
			const bound = entries.map((x) => x.data as { type?: string; folders?: { path: string }[] }).filter((d) => d.type === "boundary").at(-1);
			expect(bound?.folders?.map((f) => f.path)).not.toContain(vm);
			const ctx = mkCtx({ keys: ["n"] });
			await handlers.get("tool_call")?.({ toolName: "write", toolCallId: "g7b", input: { path: path.join(vm, "notes.txt"), content: "x" } }, ctx);
			expect(ctx.rendered.length).toBe(1);
		});

		test("G-P1.3-9 (V28): Esc closes the folder card with no answer, never a refusal: the next wall asks again", async () => {
			await start();
			const first = await walled(GH, "g9c", [gh], ["\x1b"]);
			expect(first.text).toContain("nothing was allowed");
			expect(cardsOf("g9c")).toEqual([expect.objectContaining({ answer: "aborted" })]);
			const again = await walled(GH, "g9d", [gh], ["\x1b"]);
			expect(again.ctx.rendered.length).toBe(1);
		});

		test("G-P1.3-10: a card whose signal aborted before it was built closes at once as stopped; a card pi removes unanswered settles as stopped", async () => {
			for (const [id, mode] of [["g10a", "pre-aborted"], ["g10b", "disposed"]] as const) {
				await start();
				records = (mark) => [write(gh, mark)];
				const c = call(GH, id);
				await toolCall(c);
				const ac = new AbortController();
				const ctx = mkCtx({ keys: [] });
				ctx.ui.custom = ((factory: (tui: unknown, theme: unknown, kb: unknown, done: (r: unknown) => void) => Comp & { dispose(): void }) =>
					new Promise((resolve) => {
						if (mode === "pre-aborted") ac.abort();
						const comp = factory({ requestRender: () => {} }, theme, {}, resolve);
						if (mode === "disposed") comp.dispose();
					})) as never;
				await toolResult(result(c, refusedOut(gh), c.input, 1), { ...ctx, signal: ac.signal } as unknown as ReturnType<typeof mkCtx>);
				records = () => [];
				expect([id, cardsOf(id)?.map((x) => x.answer)]).toEqual([id, ["aborted"]]);
			}
		});

		test("G-P1.3-11 (V20): an unused once answer is dropped at the next agent turn also when pi sends no prompt guidelines", async () => {
			await start();
			await walled(GH, "g11a", [gh], ["y"]);
			await handlers.get("before_agent_start")?.({ systemPromptOptions: {} }, mkCtx());
			const c = call("touch .scratch/t69/control/.github/x", "g11b");
			await toolCall(c);
			expect(policies.at(-1)?.allowExact).not.toContain(gh);
			await toolResult(result(c));
		});

		test("G-P1.3-11 (V20): two batch siblings sharing one card answered Once give one boxed run the path, not two", async () => {
			await start();
			const c1 = call("touch .scratch/t69/control/.github/a", "g11c");
			await toolCall(c1);
			const c2 = call("touch .scratch/t69/control/.github/b", "g11d");
			await toolCall(c2);
			records = (mark) => [write(gh, mark)];
			const slow = mkCtx({ keys: [] });
			let opened = false;
			slow.ui.custom = ((factory: (tui: unknown, theme: unknown, kb: unknown, done: (r: unknown) => void) => Comp) =>
				new Promise((resolve) => {
					opened = true;
					const comp = factory({ requestRender: () => {} }, theme, {}, resolve);
					comp.render(80);
					setTimeout(() => {
						clock += 1000;
						comp.handleInput("y");
						clock += KEY_SETTLE_MS;
						for (const run of [...held]) run();
					}, 30);
				})) as never;
			const first = toolResult(result(c1, refusedOut(gh), c1.input, 1), slow);
			// c2 reaches its result while c1's card is open: it awaits that card's answer instead of opening another.
			for (let i = 0; i < 500 && !opened; i++) await sleep(1);
			await Promise.all([first, toolResult(result(c2, refusedOut(gh), c2.input, 1), mkCtx({ keys: [] }))]);
			records = () => [];
			expect(cardsOf("g11d")?.map((x) => x.answer)).toEqual(["once"]);
			const n1 = call("touch .scratch/t69/control/.github/c", "g11e");
			await toolCall(n1);
			expect(policies.at(-1)?.allowExact).toContain(gh);
			await toolResult(result(n1));
			const n2 = call("touch .scratch/t69/control/.github/d", "g11f");
			await toolCall(n2);
			expect(policies.at(-1)?.allowExact).not.toContain(gh);
			await toolResult(result(n2));
		});

		test("G-P1.3-18 (Open question 5): a saved box grant reaches the box when the session starts in a folder spelled through a link", async () => {
			const ci = path.join(root, ".github/workflows/ci.yml");
			const st = new RuleStore({ env: { root, home, cdpath: false } as never, globalDir: path.join(home, ".pi", "agent", "pi-guard"), projectFile: path.join(root, ".pi", "pi-guard.json"), trusted: () => true, configFile });
			st.load();
			expect(st.grantBoxWrite(root, ci)).toBe(true);
			const link = path.join(home, "proj-link-18");
			fs.symlinkSync(root, link);
			try {
				await start(undefined, mkCtx({ cwd: link }));
				const c = call("touch x18", "g18a");
				await toolCall(c, mkCtx({ cwd: link }));
				expect(c.input.command).toStartWith("FAKEBOX ");
				expect(policies.at(-1)?.allowExact).toContain(ci);
				await toolResult(result(c), mkCtx({ cwd: link }));
			} finally {
				st.revokeBoxWrite(root, ci);
				fs.rmSync(link);
			}
		});
	});

	describe("P1.4: session answers survive resume; /guard keep lists (I.keep, V21, V28)", () => {
		const standing = path.join(home, ".pi", "agent", "pi-guard", "standing.json");
		const answers = () => entries.map((x) => x.data as { type?: string; key?: string; scope?: string; kind?: string; path?: string; undo?: boolean; root?: string }).filter((d) => d.type === "answer");
		const guardCmd = async (args: string) => {
			const ctx = mkCtx();
			await commands.get("guard")?.handler(args, ctx);
			return ctx.notes.map((n) => n.m).join("\n");
		};
		/** Resume the branch (pi --continue) and wait for the box set-up: answers replay only once it is ready (G-P1.4-3). */
		const resume = async (ctx = mkCtx()) => {
			await start(undefined, ctx, true);
			await commands.get("guard")?.handler("box on", mkCtx());
		};
		const here = fs.realpathSync(root);
		const add = (data: unknown) => entries.push({ type: "custom", customType: "pi-guard", data });
		const boxedPolicy = async (cmd: string, id: string, ctx = mkCtx()) => {
			const c = call(cmd, id);
			expect(await toolCall(c, ctx)).toBeUndefined();
			expect(c.input.command).toStartWith("FAKEBOX ");
			const p = policies.at(-1) as BoxPolicy;
			await toolResult(result(c), ctx);
			return p;
		};

		test("1, 5: session appends an answer entry, No a refused one, Once none; no card answer writes standing.json", async () => {
			await start();
			expect(fs.existsSync(standing)).toBe(false);
			await walled(GH, "k1a", [gh], ["y"]);
			expect(answers()).toEqual([]);
			await walled(GH, "k1b", [gh], ["s"]);
			expect(answers()).toEqual([expect.objectContaining({ key: `protected:${gh}`, kind: "protected", path: gh, scope: "session" })]);
			await walled("tart get mac_jr", "k1c", [path.join(vm, "config.json")], ["n"]);
			expect(answers().at(-1)).toEqual(expect.objectContaining({ key: `folder:${vm}`, kind: "folder", scope: "refused", undo: false }));
			expect(answers().length).toBe(2);
			expect(fs.existsSync(standing)).toBe(false);
		});

		test("2: a resumed branch gets its session answers and refusals back; /guard boundary lists the folder as a session answer", async () => {
			await start();
			await walled(GH, "k2a", [gh], ["s"]);
			await walled("tart get mac_jr", "k2b", [path.join(vm, "config.json")], ["s"]);
			const other = path.join(home, "other-k2/sub");
			await walled("mkdir other", "k2c", [path.join(other, "x")], ["n"]);
			await resume();
			const view = await guardCmd("boundary");
			expect(view).toContain(`${vm} (no undo, session answer)`);
			expect(view).toContain(gh);
			const p = await boxedPolicy(GH, "k2d");
			expect(p.allowExact).toContain(gh);
			expect(p.roots).toContain(vm);
			expect(p.checkpointRoots).not.toContain(vm);
			// The refusal holds: no card, told it stays refused.
			const again = await walled("mkdir other", "k2e", [path.join(other, "x")], ["s"]);
			expect(again.ctx.rendered.length).toBe(0);
			expect(cardsOf("k2e")).toEqual([expect.objectContaining({ answer: "refused-before" })]);
		});

		test("2 (F7, V37): malformed or hand-edited answer entries are skipped; a never-list, guard, git hook or root path is never granted on resume", async () => {
			await start();
			const hook = path.join(root, ".git/hooks/pre-commit");
			add({ type: "answer", key: 5, kind: "folder", path: "/x", scope: "session" });
			add({ type: "answer", key: "folder:/", kind: "folder", path: "/", scope: "session", undo: true });
			add({ type: "answer", key: `folder:${path.join(home, ".ssh/k")}`, kind: "folder", path: path.join(home, ".ssh"), scope: "session" });
			add({ type: "answer", key: `folder:${path.join(home, ".pi/agent/pi-guard/x")}`, kind: "folder", path: path.join(home, ".pi/agent/pi-guard"), scope: "session" });
			add({ type: "answer", key: `protected:${hook}`, kind: "protected", path: hook, scope: "session", undo: true });
			// A key that names another folder than the answer: not what any card offered.
			add({ type: "answer", key: `folder:${path.join(home, "a/b")}`, kind: "folder", path: path.join(home, "zzz"), scope: "session" });
			add(null);
			await resume();
			const p = await boxedPolicy("touch k2f", "k2f");
			for (const bad of ["/", path.join(home, ".ssh"), path.join(home, ".pi/agent/pi-guard"), path.join(home, "zzz")]) expect(p.roots).not.toContain(bad);
			expect(p.allowExact).not.toContain(hook);
			expect(await guardCmd("keep")).toContain("no card granted anything");
		});

		test("3, 4: /guard keep lists what cards granted (once and session, not the start folders); /guard keep <n> keeps nothing yet; a git hook path is never standing", async () => {
			await start();
			await walled(GH, "k3a", [gh], ["y"]);
			await walled("tart get mac_jr", "k3b", [path.join(vm, "config.json")], ["s"]);
			const hook = path.join(root, ".git/hooks/pre-commit");
			await walled("cp x .git/hooks/pre-commit", "k3c", [hook], ["y"]);
			await walled("mkdir other", "k3d", [path.join(home, "other-k3/sub/x")], ["n"]);
			const list = await guardCmd("keep");
			expect(list).toContain(`1. exact path ${gh} (once); standing: allowed`);
			expect(list).toContain(`2. folder ${vm} (session); standing: allowed`);
			expect(list).toContain(`3. exact path ${hook} (once); standing: no, a git hook or config path`);
			expect(list).not.toContain("other-k3");
			expect(list).not.toContain(`folder ${root}`);
			expect(await guardCmd("keep 2")).toContain("not available yet: needs a confirm step typed input cannot pass");
			expect(await guardCmd("keep 3")).toContain("cannot be kept: a git hook or config path");
			expect(await guardCmd("keep 9")).toContain("no item 9");
			expect(await guardCmd("keep x")).toContain("no item x");
			expect(fs.existsSync(standing)).toBe(false);
		});
		test("G-P1.4-7: an exact path inside a folder a card added comes back on resume, after its folder", async () => {
			await start();
			await walled("tart get mac_jr", "k7a", [path.join(vm, "config.json")], ["s"]);
			const vgh = path.join(vm, ".github");
			await walled("mkdir .github", "k7b", [vgh], ["s"]);
			expect(answers().map((a) => a.key)).toEqual([`folder:${vm}`, `protected:${vgh}`]);
			await resume();
			const p = await boxedPolicy("touch k7c", "k7c");
			expect(p.roots).toContain(vm);
			expect(p.allowExact).toContain(vgh);
		});

		test("G-P1.4-4, 10: a fork from before the answer, or a resume with pi started in another folder, gets no answer back", async () => {
			await start();
			const before = entries.length;
			await walled("tart get mac_jr", "k4a", [path.join(vm, "config.json")], ["s"]);
			expect(answers().at(-1)?.root).toBe(here);
			const all = entries.splice(0);
			// Fork: the branch ends before the answer.
			entries.push(...all.slice(0, before));
			await resume();
			expect((await boxedPolicy("touch k4b", "k4b")).roots).not.toContain(vm);
			// The whole branch, resumed with pi started in another repo.
			entries.splice(0, entries.length, ...all);
			const elsewhere = path.join(umb, "r");
			await resume(mkCtx({ cwd: elsewhere }));
			expect(await guardCmd("boundary")).not.toContain(vm);
			// Back in the folder it was answered in: it holds.
			entries.splice(0, entries.length, ...all);
			await resume();
			expect((await boxedPolicy("touch k4c", "k4c")).roots).toContain(vm);
		});

		test("G-P1.4-6: a wider folder on the branch comes back; not when it holds a folder refused on the branch", async () => {
			await start();
			const wider = path.dirname(vm);
			add({ type: "answer", key: `folder:${vm}`, kind: "folder", path: wider, scope: "session", undo: true, root: here, at: "" });
			await resume();
			const p = await boxedPolicy("touch k6a", "k6a");
			expect(p.roots).toContain(wider);
			expect(p.checkpointRoots).not.toContain(wider);
			await start();
			add({ type: "answer", key: `folder:${path.join(wider, "secret")}`, kind: "folder", path: path.join(wider, "secret"), scope: "refused", undo: false, root: here, at: "" });
			add({ type: "answer", key: `folder:${vm}`, kind: "folder", path: wider, scope: "session", undo: false, root: here, at: "" });
			await resume();
			expect((await boxedPolicy("touch k6b", "k6b")).roots).not.toContain(wider);
		});

		test("G-P1.4-3: when the box fails to set up, no resumed folder reaches the boundary or the edit tool", async () => {
			await start();
			await walled("tart get mac_jr", "k3s", [path.join(vm, "config.json")], ["s"]);
			selfOk = false;
			try {
				await resume();
				expect(await guardCmd("boundary")).not.toContain(vm);
				const ctx = mkCtx({ keys: ["n"] });
				const r = await handlers.get("tool_call")?.({ toolName: "write", toolCallId: "k3w", input: { path: path.join(vm, "notes.txt"), content: "x" } }, ctx) as Blocked;
				expect(r?.block).toBe(true);
			} finally {
				selfOk = true;
			}
		});

		test("G-P1.4-3: a folder a card granted leaves the file tools while the box is off, and comes back when it is on (V35, V34)", async () => {
			await start();
			await walled("tart get mac_jr", "k3o", [path.join(vm, "config.json")], ["s"]);
			const write = async (id: string) => {
				const ctx = mkCtx({ keys: ["n"] });
				return (await handlers.get("tool_call")?.({ toolName: "write", toolCallId: id, input: { path: path.join(vm, "notes.txt"), content: "x" } }, ctx)) as Blocked;
			};
			expect(await write("k3o1")).toBeUndefined();
			await guardCmd("box off");
			expect((await write("k3o2"))?.block).toBe(true);
			const inStart = mkCtx({ keys: ["n"] });
			expect(await handlers.get("tool_call")?.({ toolName: "write", toolCallId: "k3o4", input: { path: path.join(root, "k3o.txt"), content: "x" } }, inStart)).toBeUndefined();
			await guardCmd("box on");
			expect(await write("k3o5")).toBeUndefined();
		});

		test("G-P1.4-10 (Linux unchanged): with a bwrap backend, a resume replays no answer", async () => {
			await start();
			await walled("tart get mac_jr", "k10a", [path.join(vm, "config.json")], ["s"]);
			const named = box22 as { name: string };
			named.name = "bwrap";
			try {
				await resume();
			} finally {
				named.name = "seatbelt";
			}
			expect(await guardCmd("boundary")).not.toContain(vm);
			expect(await guardCmd("keep")).toContain("no card granted anything");
		});

		test("G-P1.4-11: two batch siblings sharing one card answered No log one refusal", async () => {
			await start();
			const c1 = call("touch .scratch/t69/control/.github/a", "k11a");
			await toolCall(c1);
			const c2 = call("touch .scratch/t69/control/.github/b", "k11b");
			await toolCall(c2);
			records = (mark) => [write(gh, mark)];
			const slow = mkCtx({ keys: [] });
			let opened = false;
			slow.ui.custom = ((factory: (tui: unknown, theme: unknown, kb: unknown, done: (r: unknown) => void) => Comp) =>
				new Promise((resolve) => {
					opened = true;
					const comp = factory({ requestRender: () => {} }, theme, {}, resolve);
					comp.render(80);
					setTimeout(() => {
						clock += 1000;
						comp.handleInput("n");
						clock += KEY_SETTLE_MS;
						for (const run of [...held]) run();
					}, 30);
				})) as never;
			const first = toolResult(result(c1, refusedOut(gh), c1.input, 1), slow);
			for (let i = 0; i < 500 && !opened; i++) await sleep(1);
			await Promise.all([first, toolResult(result(c2, refusedOut(gh), c2.input, 1), mkCtx({ keys: [] }))]);
			records = () => [];
			expect(answers().filter((a) => a.key === `protected:${gh}`)).toEqual([expect.objectContaining({ scope: "refused" })]);
		});

		test("G-P1.4-5: an exact path in a folder a card added is checked against that folder's git hooks: never standing", async () => {
			await start();
			const other = path.join(home, "repo-k5");
			fs.mkdirSync(other, { recursive: true });
			execFileSync("git", ["init", "-q", "."], { cwd: other });
			await walled("mkdir repo-k5/x", "k5a", [path.join(other, "x")], ["s"]);
			const hook = path.join(fs.realpathSync(other), ".git/hooks/pre-commit");
			await walled("cp x repo-k5/.git/hooks/pre-commit", "k5b", [hook], ["y"]);
			const list = await guardCmd("keep");
			expect(list).toContain(`exact path ${hook} (once); standing: no, a git hook or config path`);
		});
	});
});


describe("T23 (I.door): startBox gives a Seatbelt run its door and marker", () => {
	test("with a door: the marker exists 0400 before the run, the policy names socket, marker and shims, and the run's cleanup removes it; bwrap and no door: none", async () => {
		const { startBox } = await import("../src/box/run.ts");
		const { BoxState } = await import("../src/box/state.ts");
		const { CheckpointStore } = await import("../src/checkpoint/store.ts");
		const { doorPlaces, markerOf } = await import("../src/door/places.ts");
		const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "door-start-")));
		try {
			const home = path.join(top, "home");
			const root = path.join(home, "proj");
			fs.mkdirSync(root, { recursive: true });
			const scratchDir = path.join(top, "vol");
			fs.mkdirSync(scratchDir);
			const places = doorPlaces({ home }, "sess");
			const seen: (BoxPolicy | undefined)[] = [];
			const backendOf = (name: "seatbelt" | "bwrap"): BoxBackend => ({
				name,
				available: () => true,
				wrap: (command, _cwd, policy) => (seen.push(policy), { command, cleanup: () => {}, mode: "in-place" }),
				walls: () => [],
				selfTest: async () => ({ ok: true, detail: "" }),
			});
			const run = async (name: "seatbelt" | "bwrap", door: boolean, id: string) => {
				const state = new BoxState();
				state.enabled = true;
				state.ready = Promise.resolve(true);
				state.scratch = { mount: scratchDir, dev: fs.statSync(scratchDir).dev, writable: scratchDir, tmp: scratchDir, cache: scratchDir, bin: scratchDir };
				const base = path.join(home, ".pi/agent/pi-guard/checkpoints");
				const deps = { backend: backendOf(name), store: new CheckpointStore(base, { home }), lockBase: base, boxDir: path.join(top, "box"), state, ...(door ? { door: () => ({ places, waitMs: 1234 }) } : {}) };
				const d = { decision: "ask", stage: "fallback", subjects: [] } as never;
				return startBox(deps, { d, command: "true", cwd: root, env: { root, home, cdpath: false }, toolCallId: id, follows: false, roots: [] });
			};
			const r = await run("seatbelt", true, "call_1");
			expect(r.ok).toBe(true);
			if (!r.ok) return;
			const marker = markerOf(places, r.run.runId);
			// T24 review G1 F7: the probe is 0400 (the box cannot grow it; the relay reads the profile, not the mode).
			expect(fs.statSync(marker).mode & 0o777).toBe(0o400);
			expect(seen.at(-1)?.door).toEqual({ socket: places.socket, marker, markerRoot: path.dirname(places.markers), shims: places.shims, waitMs: 1234 });
			r.run.wrappedRun.cleanup();
			expect(fs.existsSync(path.dirname(marker))).toBe(false);
			const b = await run("bwrap", true, "call_2");
			expect(b.ok && seen.at(-1)?.door).toBeUndefined();
			const n = await run("seatbelt", false, "call_3");
			expect(n.ok && seen.at(-1)?.door).toBeUndefined();
		} finally {
			fs.rmSync(top, { recursive: true, force: true });
		}
	});
});
