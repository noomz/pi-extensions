/**
 * Cross-process lock for the checkpoint store (spec section 14, review round 3).
 *
 * One SQLite database, <base>/locks.db: bun:sqlite under Bun, node:sqlite (DatabaseSync) under
 * node. A holder runs BEGIN IMMEDIATE and keeps the write transaction open until fn settles, then
 * rolls back, so nothing is ever committed. The OS drops SQLite's file locks when a process dies,
 * so a killed holder frees the lock at once and there is no stale-lock reclaim code.
 *
 * SQLite locks at database granularity, so every key shares one write lock: holders of "store"
 * and holders of a root key exclude each other. That is stricter than the per-key contract
 * (snapshot and prune take "store"; restore and overlay apply take "store" and the root key)
 * and cannot deadlock. `keys` is kept for the contract and for the timeout message.
 *
 * A holder that already holds the lock (same async context) runs nested calls directly, so
 * restore can take its pre-rollback snapshot without waiting on itself.
 *
 * If neither driver loads, withStoreLock rejects with "checkpoint lock unavailable", so callers
 * fail closed.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import fs from "node:fs";
import path from "node:path";

/** The lock stayed busy for the whole timeout. */
export class LockTimeout extends Error {
	constructor(keys: string[]) {
		super(`checkpoint store busy: could not take ${keys.join(" + ")}`);
		this.name = "LockTimeout";
	}
}

interface Db {
	exec(sql: string): unknown;
	close(): void;
}
type OpenDb = (file: string) => Db;

let opener: Promise<OpenDb> | undefined;

/** Load the SQLite driver of the running runtime, once. */
function loadDriver(): Promise<OpenDb> {
	opener ??= (async (): Promise<OpenDb> => {
		try {
			if (typeof (globalThis as { Bun?: unknown }).Bun !== "undefined") {
				const { Database } = await import("bun:sqlite");
				return (file) => new Database(file, { create: true });
			}
			// node:sqlite prints one ExperimentalWarning when it loads. Drop that warning only.
			const emit = process.emitWarning;
			process.emitWarning = ((warning: string | Error, ...rest: unknown[]) => {
				const text = typeof warning === "string" ? warning : warning.message;
				const type = typeof rest[0] === "string" ? rest[0] : (rest[0] as { type?: string } | undefined)?.type ?? (warning as Error).name;
				if (type === "ExperimentalWarning" && /sqlite/iu.test(text)) return;
				return (emit as (...a: unknown[]) => void).call(process, warning, ...rest);
			}) as typeof process.emitWarning;
			try {
				const { DatabaseSync } = await import("node:sqlite");
				return (file) => new DatabaseSync(file);
			} finally {
				process.emitWarning = emit;
			}
		} catch (err) {
			opener = undefined;
			throw new Error(`checkpoint lock unavailable: no SQLite driver (${err instanceof Error ? err.message : String(err)})`);
		}
	})();
	return opener;
}

const held = new AsyncLocalStorage<Set<string>>();
const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export async function withStoreLock<T>(base: string, keys: string[], fn: () => Promise<T>, timeoutMs = 10_000): Promise<T> {
	const lockPath = path.join(path.resolve(base), "locks.db");
	if (held.getStore()?.has(lockPath)) return fn();
	const open = await loadDriver();
	fs.mkdirSync(path.dirname(lockPath), { recursive: true, mode: 0o700 });
	const sorted = [...new Set(keys)].sort();
	const db = open(lockPath);
	try {
		// No synchronous wait: it would freeze pi's TUI. The loop below waits without blocking.
		db.exec("PRAGMA busy_timeout = 0");
		const deadline = Date.now() + timeoutMs;
		for (;;) {
			try {
				db.exec("BEGIN IMMEDIATE");
				break;
			} catch (err) {
				if (!/locked|busy/iu.test(String(err))) throw err;
				if (Date.now() >= deadline) throw new LockTimeout(sorted);
				await sleep(10 + Math.random() * 15);
			}
		}
		try {
			return await held.run(new Set([...(held.getStore() ?? []), lockPath]), fn);
		} finally {
			try {
				db.exec("ROLLBACK");
			} catch {}
		}
	} finally {
		db.close();
	}
}
