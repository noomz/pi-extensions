/**
 * SPEC-boundary I.door (T23): stale door places. Each start of a session's doors owns s/<name>.sock, p/<name>/ and the
 * marker folder <markers>/<name>, and writes s/<name>.owner (pi's pid and the relay's) before it lays out the rest. A pi
 * that died (a crash, SIGKILL) never ran stop(), so its places stay. At its own start a door removes the places of every
 * other name whose owner pi is gone. A live owner's places are never removed: a pid that is alive keeps them, even when
 * it was reused (the safe side). A name with no owner record (left by a build before the record) goes only when its
 * socket is definitely gone (the connect is refused, or there is no socket) and every part of it is older than the grace,
 * so a start in progress is never swept. Review P2.2 F18: a timeout, a permission error or a lack of resources proves
 * nothing, so such a name is kept; the owner record is read again right before anything is removed.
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

/** What a connect to the socket shows: live (accepted), gone (refused, or no socket there), or unknown (anything else). */
export type Probe = "live" | "gone" | "unknown";
export function probeSocket(sock: string, ms = 500): Promise<Probe> {
	return new Promise((resolve) => {
		const c = net.connect(sock);
		let settled = false;
		const done = (p: Probe) => {
			if (settled) return;
			settled = true;
			c.destroy();
			resolve(p);
		};
		c.once("connect", () => done("live"));
		c.once("error", (e: NodeJS.ErrnoException) => done(e.code === "ECONNREFUSED" || e.code === "ENOENT" || e.code === "ENOTSOCK" ? "gone" : "unknown"));
		setTimeout(() => done("unknown"), ms).unref?.();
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
export async function sweepStale(own: DoorPlaces, o: { alive?: (pid: number) => boolean; graceMs?: number; now?: number; probe?: (sock: string) => Promise<Probe>; keep?: (name: string) => boolean } = {}): Promise<string[]> {
	const probe = o.probe ?? probeSocket;
	const alive = o.alive ?? pidAlive;
	const grace = o.graceMs ?? SWEEP_GRACE_MS;
	const now = o.now ?? Date.now();
	const sDir = path.dirname(own.socket);
	const pDir = path.dirname(own.shims);
	const mDir = path.dirname(own.markers);
	const mine = path.basename(own.shims);
	const jDir = path.join(own.home, "j");
	const all = new Set([...names(sDir, /\.(sock|owner|jobs)$/), ...names(pDir), ...names(mDir), ...names(jDir)].filter((n) => NAME.test(n) && n !== mine));
	const removed: string[] = [];
	for (const n of [...all].sort()) {
		const sock = path.join(sDir, `${n}.sock`);
		const owner = path.join(sDir, `${n}.owner`);
		const parts = [sock, path.join(pDir, n), path.join(mDir, n)];
		// T24 (D9): a start with a job record keeps its places unless the session start's leftover check let it go (its owner
		// gone and nothing left under its markers); with no such check (no guard-door to scan with) it is always kept.
		const jobs = path.join(sDir, `${n}.jobs`);
		if (o.keep ? o.keep(n) : fs.existsSync(jobs)) continue;
		const ownerGone = (): boolean | undefined => {
			let rec: { pid?: unknown; relay?: unknown } | undefined;
			try {
				rec = JSON.parse(fs.readFileSync(owner, "utf8"));
			} catch {
				return undefined;
			}
			return typeof rec?.pid === "number" ? !alive(rec.pid) && !(typeof rec.relay === "number" && alive(rec.relay)) : undefined;
		};
		let stale = ownerGone();
		if (stale === undefined) {
			const young = parts.some((p) => {
				const t = mtime(p);
				return t !== undefined && now - t < grace;
			});
			stale = !young && (!fs.existsSync(sock) || (await probe(sock)) === "gone");
			// The probe took a while: an owner that wrote its record since then decides.
			if (stale && fs.existsSync(owner)) stale = ownerGone() === true;
		}
		if (!stale) continue;
		for (const p of [...parts, owner, jobs, path.join(jDir, n)]) fs.rmSync(p, { recursive: true, force: true });
		removed.push(n);
	}
	return removed;
}
