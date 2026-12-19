/**
 * The box cost of 20 plain calls (T22 perf base for P1.2): git status, ls and cat README.md (7, 7 and 6 times), each through
 * the given build's measureBoxCost (src/box/cost.ts) with the real Seatbelt backend, in a scratch clone. Prints the
 * median and p95 of start + checkpoint ms. macOS only.
 *   bun bench/route-cost.ts <pi-guard dir> [clone dir, default /tmp/pg-live/tunnelkeeper]
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const dir = process.argv[2];
if (!dir) throw new Error("usage: bun bench/route-cost.ts <pi-guard dir> [clone dir]");
const root = fs.realpathSync(process.argv[3] ?? "/tmp/pg-live/tunnelkeeper");
const src = (f: string) => import(path.resolve(dir, "src", f));
const [{ measureBoxCost }, { BoxState }, { createSeatbeltBackend }, { buildPolicy }, { CheckpointStore }, { parseCommand }, { worktreesOf, pathDirsOf }] = await Promise.all(
	["box/cost.ts", "box/state.ts", "box/seatbelt.ts", "box/policy.ts", "checkpoint/store.ts", "parse.ts", "effects.ts"].map(src),
);

const home = os.homedir();
const base = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-route-cost-"));
const calls = [...Array(7).fill("git status"), ...Array(7).fill("ls"), ...Array(6).fill("cat README.md")];
const ms: number[] = [];
const skipped: string[] = [];
try {
	const env = { root, home, cdpath: false, written: new Set<string>(), worktrees: worktreesOf(root), pathDirs: pathDirsOf(process.env.PATH, home) };
	const store = new CheckpointStore(path.join(base, "checkpoints"), { home });
	const deps = { backend: createSeatbeltBackend({ profileDir: path.join(base, "box") }), store, lockBase: path.join(base, "checkpoints"), boxDir: path.join(base, "box"), state: new BoxState() };
	fs.mkdirSync(deps.boxDir, { recursive: true });
	const policy = buildPolicy(env, { caches: false, processEnv: process.env });
	// As the guard does at session start: the self-test proves the walls and picks the box shell the probe runs with.
	const probe = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-route-probe-")));
	const self = await deps.backend.selfTest({ ...policy, writable: [...policy.writable, probe] }, probe);
	fs.rmSync(probe, { recursive: true, force: true });
	if (!self.ok) throw new Error(`self-test failed: ${self.detail}`);
	if (self.shell) deps.state.shell = self.shell;
	// The probe skips a root with no checkpoint yet: warm it once, untimed.
	const warm = await store.snapshot([root], "warm");
	if (!warm.ok) throw new Error(`warm-up checkpoint failed: ${warm.why}`);

	for (const command of calls) {
		const c = await measureBoxCost(deps, env, parseCommand(command, root, env).commands, { policy });
		if ("skipped" in c) skipped.push(`${command}: ${c.skipped}`);
		else ms.push(c.startMs + (c.checkpointMs ?? 0));
	}
} finally {
	fs.rmSync(base, { recursive: true, force: true });
}
if (!ms.length) throw new Error(`every call skipped: ${skipped.join("; ")}`);
ms.sort((a, b) => a - b);
const q = (p: number) => ms[Math.min(ms.length - 1, Math.ceil(p * ms.length) - 1)];
console.log(`route cost ${path.resolve(dir)}: n=${ms.length}/${calls.length} median ${q(0.5)} ms p95 ${q(0.95)} ms (start + checkpoint)${skipped.length ? `; skipped ${skipped.join("; ")}` : ""}`);
// G24 (Gemini review of P1.1, G-P1.1-11): a run where any call skipped measured less than it says.
if (skipped.length) process.exitCode = 1;
