/**
 * SPEC-boundary T21: what a call that ran on the host would pay in the box. Record only: logged as a box-cost entry,
 * never read by a decision.
 *
 * Three numbers, from the places that do not freeze pi:
 * - watchMs: the kernel denial watch (macOS `log stream`) until it is ready.
 * - startMs: `true` under the self-test's policy, run in the box. A box start depends on the profile's size, not on
 *   which folders it names, so the self-test's policy stands in (policy: "self-test").
 * - checkpointMs: a dry-run snapshot of the call's roots (store.ts SnapOptions.dryRun), after the call's own writes: the
 *   warm check the next boxed call would pay. It commits nothing and skips at once when the store lock is held.
 * The policy's own cost is never measured here: buildPolicy is synchronous fs work whose secret-scan cache is cold after
 * most host calls, so run on pi's event loop it would freeze pi. startBox measures it (box-result policyMs).
 */
import { randomBytes } from "node:crypto";
import type { Env } from "../effects.ts";
import type { SimpleCommand } from "../parse.ts";
import type { BoxDeps } from "./run.ts";
import { runRoots } from "./roots.ts";
import { runBash } from "./seatbelt.ts";
import type { BoxPolicy } from "./types.ts";

/** One eligible host call in this many is sampled. */
export const PROBE_EVERY = 10;
/** The longest the probe's box start may run. */
const START_MAX_MS = 10_000;

export interface BoxCost {
	watchMs?: number;
	startMs: number;
	checkpointMs?: number;
	/** How many of the call's roots changed since their newest checkpoint. */
	changed?: number;
	policy: "self-test";
}

export type BoxCostSkip = "not-seatbelt" | "busy" | "locked" | "no-root" | "cold-root" | "no-policy" | "too-many-files" | "too-slow" | "start-failed" | "aborted" | (string & {});

class Aborted extends Error {}

/**
 * Measures the box cost of a host call's commands. Skips with "busy" when another probe runs or any gated call or boxed
 * run is in flight, and with "locked" when the checkpoint store is held: it never waits on a boxed call. While it runs,
 * state.probe holds its AbortController; startBox aborts it ("aborted").
 */
export async function measureBoxCost(
	deps: BoxDeps,
	env: Env,
	commands: SimpleCommand[] | undefined,
	opts: { policy: BoxPolicy | undefined; run?: (cmd: string, signal: AbortSignal) => Promise<{ code: number | null; timedOut?: boolean }> },
): Promise<BoxCost | { skipped: BoxCostSkip }> {
	const { backend, state } = deps;
	if (backend?.name !== "seatbelt") return { skipped: "not-seatbelt" };
	if (!opts.policy) return { skipped: "no-policy" };
	if (state.probe || state.inflight.size || state.boxed.size || state.warming) return { skipped: "busy" };
	const rr = runRoots(env, commands);
	if (!rr.ok) return { skipped: "no-root" };
	const ac = new AbortController();
	state.probe = ac;
	const policy = opts.policy;
	const signal = ac.signal;
	const live = () => {
		if (signal.aborted) throw new Aborted();
	};
	/** p, or Aborted as soon as the probe is aborted. */
	const orAbort = <T>(p: Promise<T>) =>
		new Promise<T>((resolve, reject) => {
			const stop = () => reject(new Aborted());
			if (signal.aborted) return stop();
			signal.addEventListener("abort", stop, { once: true });
			p.then(resolve, reject).finally(() => signal.removeEventListener("abort", stop));
		});
	try {
		// First the checkpoint check: with the lock held elsewhere it skips before anything is spawned.
		let checkpoint: { checkpointMs: number; changed: number } | undefined;
		if (rr.roots.length) {
			const t = performance.now();
			const snap = await deps.store.snapshot(rr.roots, "cost", { dryRun: true, lockTimeoutMs: 0, signal });
			live();
			if (!snap.ok) return { skipped: snap.why };
			checkpoint = { checkpointMs: Math.round(performance.now() - t), changed: snap.changed?.length ?? 0 };
		}
		let watchMs: number | undefined;
		if (backend.watch) {
			const t = performance.now();
			const pending = backend.watch();
			// Aborted before the watch is ready: stop it once it is, or `log stream` would run on to its cap.
			const watch = await orAbort(pending).catch((e: unknown) => {
				void pending.then((w) => w?.stop(), () => {});
				throw e;
			});
			watch?.stop();
			if (watch) watchMs = Math.round(performance.now() - t);
		}
		live();
		const w = backend.wrap("true", env.root, policy, { shell: state.shell.path, runId: `cost-${randomBytes(4).toString("hex")}` });
		// Gemini review G10: an abort kills the child (runBash's signal); the profile is removed only once the child is gone,
		// while the probe itself returns at once. A start that failed or ran past its cap is no box start.
		const t = performance.now();
		// Codex review 2, C8: the profile's removal runs detached; a failure there is dropped, never an unhandled rejection.
		const cleanup = () => {
			try {
				w.cleanup();
			} catch {}
		};
		let running: Promise<{ code: number | null; timedOut?: boolean }>;
		try {
			running = opts.run ? opts.run(w.command, signal) : runBash(w.command, env.root, START_MAX_MS, signal);
		} catch (e) {
			cleanup();
			throw e;
		}
		void running.then(cleanup, cleanup);
		const res = await orAbort(running);
		const startMs = Math.round(performance.now() - t);
		live();
		if (res.timedOut) return { skipped: "too-slow" };
		if (res.code !== 0) return { skipped: "start-failed" };
		return { ...(watchMs === undefined ? {} : { watchMs }), startMs, ...(checkpoint ?? {}), policy: "self-test" };
	} catch (e) {
		if (e instanceof Aborted || signal.aborted) return { skipped: "aborted" };
		throw e;
	} finally {
		if (state.probe === ac) state.probe = undefined;
	}
}
