/**
 * Cross-process lock for the checkpoint store (spec section 14, review round 3).
 *
 * One bun:sqlite database, <base>/locks.db. A holder runs BEGIN IMMEDIATE and keeps the write
 * transaction open until fn settles, then rolls back, so nothing is ever committed. The OS drops
 * SQLite's file locks when a process dies, so a killed holder frees the lock at once and there
 * is no stale-lock reclaim code.
 *
 * SQLite locks at database granularity, so every key shares one write lock: holders of "store"
 * and holders of a root key exclude each other. That is stricter than the per-key contract
 * (snapshot and prune take "store"; restore and overlay apply take "store" and the root key)
 * and cannot deadlock. `keys` is kept for the contract and for the timeout message.
 *
 * A holder that already holds the lock (same async context) runs nested calls directly, so
 * restore can take its pre-rollback snapshot without waiting on itself.
 */
import { Database } from "bun:sqlite";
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

const held = new AsyncLocalStorage<Set<string>>();
const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export async function withStoreLock<T>(base: string, keys: string[], fn: () => Promise<T>, timeoutMs = 10_000): Promise<T> {
	const lockPath = path.join(path.resolve(base), "locks.db");
	if (held.getStore()?.has(lockPath)) return fn();
	fs.mkdirSync(path.dirname(lockPath), { recursive: true, mode: 0o700 });
	const sorted = [...new Set(keys)].sort();
	const db = new Database(lockPath, { create: true });
	try {
		db.exec("PRAGMA busy_timeout = 20");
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
