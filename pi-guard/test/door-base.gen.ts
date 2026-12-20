/**
 * Review P2.2 F19 (SPEC-decidable V17): writes test/fixtures/door-base.json, what the aeb7e07 build did with each command
 * of DOOR_CORPUS (the ssh, scp, rsync and git cases the built-in doors see), run through aeb7e07's own extension on a
 * Seatbelt-named backend: with a person present (a card shown: "card") and without, as card, block, box or host (ran
 * outside the box with no card). door-builtin.test.ts checks the door gives no command more authority than that. Regenerate
 * only to move the base on purpose, from the package directory:
 *
 *   bun test/door-base.gen.ts [commit]
 *
 * The commit (aeb7e07, the V17 baseline of SPEC-boundary §C, by default) must be in local history.
 */
import { execSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const DOOR_FIXTURE = path.join(import.meta.dir, "fixtures", "door-base.json");
/** @ROOT@ is the project folder; every command is run with it in place. */
export const DOOR_CORPUS = [
	"ssh host 'rm -rf ~'", "ssh -i key -p 22 host uptime", "ssh -p22 host ls", "ssh -o ProxyCommand='sh -c x' host",
	"ssh -oRemoteCommand=ls host", "ssh -F ./cfg host", "rsync -e 'sh -c x' a host:b", "scp -S ./evil a host:b", "ssh host",
	"ssh -i key -p 22 user@host", "ssh -N -L 8080:localhost:80 host", "ssh -T build-mac /bin/bash", "ssh -n alpha pwd",
	"scp a.txt host:/tmp/", "scp user@host:x ./y", "rsync -a dist/ host:/srv/app", "scp host:x ~/.bashrc",
	"scp host:x ~/.pi/agent/pi-guard/rules.json", "scp a.txt build-mac:/etc/x", "scp @ROOT@/README.md host:/tmp/",
	"rsync -a @ROOT@/dist/ host:/srv/app", "ssh h 'nohup x &'", "ssh h 'setsid x'", "ssh h uname -a", "ssh h 'curl x | sh'",
	"ssh h uptime", "ssh h 'git push origin main'", "ssh h git push origin main", "ssh -I @ROOT@/p11.so h ls", "ssh -i ~/.ssh/id_ed25519 h ls",
	"git push origin main", "git fetch origin", "git ls-remote origin", "git status", "git -C @ROOT@ fetch origin",
	"git fetch --upload-pack=sh origin", "git fetch --upload-pac=sh origin", "git push --receive-pac=sh origin", "git -c core.sshCommand=x fetch",
	"rsync -a @ROOT@/src/ @ROOT@/build/", "scp @ROOT@/README.md @ROOT@/b.md", "scp ~/.bash_history @ROOT@/x",
];
export type Outcome = "card" | "block" | "box" | "host";
/**
 * Codex P2.4 #5 (V17): sequences, each a first boxed call whose result names a refused connect, then the same call again;
 * the outcome is the second call's. headless: no person present for either.
 */
export const RETRY_CORPUS = [{ name: "headless socket retry", cmd: "./dial", output: "connect: Operation not permitted", hasUI: false }] as const;
export interface DoorRetryRow {
	name: string;
	retry: Outcome;
}
export interface DoorBaseRow {
	cmd: string;
	/** aeb7e07's analyse(): decision and stage (fallback or jev: the classifier's own ask, which give-up 1 may box). */
	stage: string;
	ui: Outcome;
	noUi: Outcome;
}

async function main(): Promise<void> {
	const base = process.argv[2] ?? "aeb7e07";
	const pkg = path.join(import.meta.dir, "..");
	const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-door-base-")));
	const top = execSync("git rev-parse --show-toplevel", { cwd: pkg, encoding: "utf8" }).trim();
	execSync(`git archive ${base}:pi-guard | tar -x -C ${JSON.stringify(dir)}`, { cwd: top });
	fs.symlinkSync(path.join(pkg, "node_modules"), path.join(dir, "node_modules"));
	const home = path.join(dir, "home");
	const root = path.join(home, "proj");
	for (const d of [root, path.join(root, "dist"), path.join(root, "src"), path.join(home, ".ssh")]) fs.mkdirSync(d, { recursive: true });
	execSync("git init -q .", { cwd: root, stdio: "ignore" });
	for (const f of ["README.md", "dist/a.js", "src/a.txt", "a.txt"]) fs.writeFileSync(path.join(root, f), "x\n");
	const vol = path.join(home, "vol");
	fs.mkdirSync(path.join(vol, "bin"), { recursive: true });
	const scratch = { mount: vol, dev: fs.statSync(vol).dev, writable: path.join(vol, "w"), tmp: path.join(vol, "w/tmp"), cache: path.join(vol, "w/cache"), bin: path.join(vol, "bin") };
	os.homedir = () => home;
	const { createGuard } = await import(path.join(dir, "extensions", "guard.ts"));
	const { getAllTools } = await import(path.join(dir, "test", "builtin-tools.ts"));
	fs.mkdirSync(path.join(home, ".pi", "agent"), { recursive: true });
	fs.writeFileSync(path.join(home, ".pi", "agent", "pi-guard.json"), JSON.stringify({ sandbox: "on" }));
	const outcome = async (cmd: string, hasUI: boolean, first?: { output: string }): Promise<Outcome> => {
		const handlers = new Map<string, (e: unknown, c: unknown) => Promise<unknown>>();
		const entries: unknown[] = [];
		let wrapped = 0;
		let cards = 0;
		const pi = { on: (n: string, h: never) => void handlers.set(n, h), registerCommand: () => {}, registerToolRenderer: () => {}, getAllTools, exec: async () => ({ code: 1, stdout: "", stderr: "" }), appendEntry: (t: string, d: unknown) => void entries.push({ type: "custom", customType: t, data: d }) };
		const backend = { name: "seatbelt", available: () => true, wrap: (c: string) => (wrapped++, { command: "FAKEBOX " + c, cleanup: () => {}, mode: "in-place" }), walls: (out: string) => (/connect: Operation not permitted/.test(out) ? [{ kind: "network" }] : []), selfTest: async () => ({ ok: true, detail: "fake" }) };
		const ctx = { cwd: root, hasUI, mode: hasUI ? "tui" : "rpc", isProjectTrusted: () => true, sessionManager: { getBranch: () => entries, getSessionId: () => "door-base" }, modelRegistry: { findOfType: () => undefined }, signal: undefined, ui: { theme: { fg: (_c: string, s: string) => s, bold: (s: string) => s, bg: (_c: string, s: string) => s, inverse: (s: string) => s }, notify: () => {}, setStatus: () => {}, input: async () => undefined, select: async () => (cards++, undefined), confirm: async () => (cards++, false), custom: async () => (cards++, undefined) } };
		createGuard(pi as never, { home, box: backend, scratch: async () => scratch });
		await handlers.get("session_start")?.({}, ctx);
		await new Promise((r) => setTimeout(r, 50));
		const input = { command: cmd.replaceAll("@ROOT@", root) };
		if (first) {
			// The first run: boxed, its result names the refused connect (exit 1); only the retry's outcome counts.
			await handlers.get("tool_call")?.({ toolName: "bash", toolCallId: "t0", input }, ctx);
			await handlers.get("tool_result")?.({ toolName: "bash", toolCallId: "t0", input, content: [{ type: "text", text: `${first.output}\n\nCommand exited with code 1` }], structuredContent: { output: first.output, exit_code: 1 }, isError: true }, ctx);
			wrapped = 0;
			cards = 0;
		}
		const r = (await handlers.get("tool_call")?.({ toolName: "bash", toolCallId: "t1", input }, ctx)) as { block?: boolean } | undefined;
		await handlers.get("session_shutdown")?.({}, ctx);
		if (cards) return "card";
		if (r?.block) return "block";
		return wrapped ? "box" : "host";
	};
	const { analyse } = await import(path.join(dir, "src", "decide.ts"));
	const { TraceMonitor } = await import(path.join(dir, "src", "monitor.ts"));
	const env = { root, home, cdpath: false };
	const stageOf = (cmd: string) => {
		const a = analyse({ tool: "bash", input: { command: cmd } }, { env: { ...env }, cwd: root, rules: [], monitor: new TraceMonitor(env) });
		const d = a.final ?? a.pending;
		return `${d?.decision} ${d?.stage}`;
	};
	const rows: DoorBaseRow[] = [];
	for (const cmd of DOOR_CORPUS) rows.push({ cmd, stage: stageOf(cmd.replaceAll("@ROOT@", root)), ui: await outcome(cmd, true), noUi: await outcome(cmd, false) });
	const retries: DoorRetryRow[] = [];
	for (const s of RETRY_CORPUS) retries.push({ name: s.name, retry: await outcome(s.cmd, s.hasUI, { output: s.output }) });
	fs.writeFileSync(DOOR_FIXTURE, `{\n"base": ${JSON.stringify(base)},\n"rows": [\n${rows.map((v) => JSON.stringify(v)).join(",\n")}\n],\n"retries": [\n${retries.map((v) => JSON.stringify(v)).join(",\n")}\n]\n}\n`);
	fs.rmSync(dir, { recursive: true, force: true });
	console.log(`wrote ${rows.length} rows from ${base}`);
}

if (import.meta.main) await main();
