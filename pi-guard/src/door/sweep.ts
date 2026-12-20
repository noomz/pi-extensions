/**
 * SPEC-boundary I.door (T23): stale door places. Each start of a session's doors owns s/<name>.sock, p/<name>/ and the
 * marker folder <markers>/<name>, and writes s/<name>.owner (pi's pid and the relay's) before it lays out the rest. A pi
 * that died (a crash, SIGKILL) never ran stop(), so its places stay. At its own start a door removes the places of every
 * other name whose owner pi is gone. A live owner's places are never removed: a pid that is alive keeps them, even when
 * it was reused (the safe side). A name with no owner record (left by a build before the record) goes only when its
 * socket refuses a connect and every part of it is older than the grace, so a start in progress is never swept.
 */
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import type { DoorPlaces } from "./places.ts";

/** A door place name: <session8> or <session8>-<instance>. */
const NAME = /^[0-9a-f]{8}(?:-[0-9a-f]{8})?$/;
export const SWEEP_GRACE_MS = 60_000;

export const ownerFile = (p: Pick<DoorPlaces, "socket">) => p.socket.replace(/\.sock$/, ".owner");

/** process.kill(pid, 0): EPERM is a live process of another user. */
export function pidAlive(pid: number): boolean {
	if (!Number.isInteger(pid) || pid <= 0) return false;
	try {
		process.kill(pid, 0);
		return true;
	} catch (e) {
		return (e as NodeJS.ErrnoException).code === "EPERM";
	}
}

/** True when something accepts a connect on the socket (a live relay). */
function connectable(sock: string): Promise<boolean> {
	return new Promise((resolve) => {
		const c = net.connect(sock);
		const done = (ok: boolean) => {
			c.destroy();
			resolve(ok);
		};
		c.once("connect", () => done(true));
		c.once("error", () => done(false));
		setTimeout(() => done(false), 500).unref?.();
	});
}

const names = (dir: string, strip?: RegExp) => {
	try {
		return fs.readdirSync(dir).map((n) => (strip ? n.replace(strip, "") : n));
	} catch {
		return [];
	}
};
const mtime = (p: string) => fs.lstatSync(p, { throwIfNoEntry: false })?.mtimeMs;

/** Removes the places of other door starts whose owner is gone; returns the names removed. */
export async function sweepStale(own: DoorPlaces, o: { alive?: (pid: number) => boolean; graceMs?: number; now?: number } = {}): Promise<string[]> {
	const alive = o.alive ?? pidAlive;
	const grace = o.graceMs ?? SWEEP_GRACE_MS;
	const now = o.now ?? Date.now();
	const sDir = path.dirname(own.socket);
	const pDir = path.dirname(own.shims);
	const mDir = path.dirname(own.markers);
	const mine = path.basename(own.shims);
	const all = new Set([...names(sDir, /\.(sock|owner)$/), ...names(pDir), ...names(mDir)].filter((n) => NAME.test(n) && n !== mine));
	const removed: string[] = [];
	for (const n of [...all].sort()) {
		const sock = path.join(sDir, `${n}.sock`);
		const owner = path.join(sDir, `${n}.owner`);
		const parts = [sock, path.join(pDir, n), path.join(mDir, n)];
		let stale: boolean;
		let rec: { pid?: unknown; relay?: unknown } | undefined;
		try {
			rec = JSON.parse(fs.readFileSync(owner, "utf8"));
		} catch {
			rec = undefined;
		}
		if (rec && typeof rec.pid === "number") stale = !alive(rec.pid) && !(typeof rec.relay === "number" && alive(rec.relay));
		else {
			const young = parts.some((p) => {
				const t = mtime(p);
				return t !== undefined && now - t < grace;
			});
			stale = !young && !(fs.existsSync(sock) && (await connectable(sock)));
		}
		if (!stale) continue;
		for (const p of [...parts, owner]) fs.rmSync(p, { recursive: true, force: true });
		removed.push(n);
	}
	return removed;
}
