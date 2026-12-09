import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { codeBearingName, protectedRel } from "../code-bearing.ts";
import type { BoxPolicy, Wall } from "./types.ts";

/**
 * Applying a finished bwrap run's overlay upper dir to the real root (spec §14, "Linux uses an overlay").
 * Lock-free: the caller holds the per-root lock and computes startedAt (Task 6). No boxed process is left when this runs:
 * the run's pid namespace died with it.
 */

export interface ApplyResult {
	/** Real paths written, created, replaced or deleted. */
	applied: string[];
	/** Changes held back. */
	held: Wall[];
	/** Real paths left alone because they changed on the real side during the run. */
	conflicts: string[];
}

const under = (p: string, dir: string) => (dir === "/" ? p !== "/" : p.startsWith(`${dir}/`));
const atOrUnder = (p: string, dir: string) => p === dir || under(p, dir);
const lstat = (p: string) => fs.lstatSync(p, { throwIfNoEntry: false });
/** Mode bits applied: setuid, setgid and sticky are dropped. */
const perm = (s: fs.Stats) => s.mode & 0o777;
const SKIP_DIRS = new Set(["node_modules"]);

/** The git blob id of data, so values compare with what the checkpoint store reports for a file. */
export function blobHash(data: Buffer | string): string {
	const b = typeof data === "string" ? Buffer.from(data) : data;
	return createHash("sha1").update(`blob ${b.length}\0`).update(b).digest("hex");
}

/** Stands for a file the guard cannot read: it never equals a blob id, so a check against it fails safe. */
const UNREADABLE = "?";

/** The blob id at p: file content, or a symlink's target text; "" when missing; undefined for a dir or a special file. */
function hashAt(p: string): string | undefined {
	const s = lstat(p);
	if (!s) return "";
	if (s.isSymbolicLink()) return blobHash(fs.readlinkSync(p));
	if (!s.isFile()) return undefined;
	try {
		return blobHash(readNoFollow(p));
	} catch {
		return UNREADABLE;
	}
}

/** rel → git blob id at root now ("" for a missing path). Dirs and special files are left out. Links are not followed. */
export function snapshotHashes(root: string, rels: string[]): Map<string, string> {
	const out = new Map<string, string>();
	for (const rel of rels) {
		const h = hashAt(path.join(root, rel));
		if (h !== undefined && h !== UNREADABLE) out.set(rel, h);
	}
	return out;
}

type GetXattr = (file: string, name: string) => string | undefined;
let ffiXattr: GetXattr | undefined;

/**
 * Every user.overlay.* xattr under upper, read by one getfattr (attr package) run, for Node, which has no bun:ffi. -P and
 * -h read links themselves and never walk through them, as lgetxattr does. Only user.* is read: bwrap mounts the overlay
 * in a user namespace, where trusted.* cannot be set. Values come hex-encoded (-e hex), so any bytes decode exactly.
 * Any failure (getfattr missing, a timeout, an unreadable dir in the upper) throws: the apply becomes a wall and the
 * bwrap self-test fails closed, instead of an xattr reading as absent.
 */
export function getfattrDump(upper: string, bin = "getfattr", timeoutMs = 30_000): GetXattr {
	const r = spawnSync(bin, ["-R", "-P", "-h", "--absolute-names", "-d", "-e", "hex", "-m", "^user\\.overlay\\.", "--", upper], {
		stdio: ["ignore", "pipe", "pipe"],
		timeout: timeoutMs,
		maxBuffer: 64 << 20,
	});
	if ((r.error as NodeJS.ErrnoException | undefined)?.code === "ENOENT") throw new Error("overlay: neither bun:ffi nor getfattr is available to read overlay xattrs");
	if (r.error) throw new Error(`overlay: getfattr failed: ${r.error.message}`);
	if (r.status !== 0) throw new Error(`overlay: getfattr failed (${r.signal ?? `exit ${r.status}`}): ${r.stderr.toString("utf8").trim().slice(0, 300)}`);
	const attrs = new Map<string, string>();
	let file: string | undefined;
	// getfattr writes names byte by byte with \ooo escapes (\012 for a newline, \134 for a backslash).
	const bytes = (s: string) => Buffer.from(s.replace(/\\([0-7]{3})/gu, (_, o: string) => String.fromCharCode(Number.parseInt(o, 8))), "latin1");
	for (const line of r.stdout.toString("latin1").split("\n")) {
		if (!line) continue;
		const m = /^([^=]+)=0x([0-9a-fA-F]*)$/u.exec(line);
		if (line.startsWith("# file: ")) {
			// A name that is not valid UTF-8 would decode to U+FFFD and could stand for another file: refuse it.
			const b = bytes(line.slice(8));
			const name = b.toString("utf8");
			if (!Buffer.from(name, "utf8").equals(b)) throw new Error(`overlay: a file name in the upper is not valid UTF-8: ${name}`);
			file = path.normalize(name);
		} else if (m && file !== undefined) attrs.set(`${file}\0${bytes(m[1]).toString("utf8")}`, Buffer.from(m[2], "hex").toString("utf8"));
		else throw new Error(`overlay: unexpected getfattr output: ${line.slice(0, 200)}`);
	}
	return (f, name) => attrs.get(`${f}\0${name}`);
}

/** Overlay xattr reader for one upper dir, only on Linux, where overlayfs runs: bun:ffi lgetxattr under Bun, one getfattr dump under Node. */
async function xattrReader(upper: string): Promise<GetXattr> {
	if (process.platform !== "linux") return () => undefined;
	if (!process.versions.bun) return getfattrDump(upper);
	if (ffiXattr) return ffiXattr;
	const { dlopen, FFIType, ptr } = await import("bun:ffi");
	let lib: ReturnType<typeof open> | undefined;
	function open(name: string) {
		return dlopen(name, { lgetxattr: { args: [FFIType.ptr, FFIType.ptr, FFIType.ptr, FFIType.u64], returns: FFIType.i64 } });
	}
	for (const name of ["libc.so.6", "libc.so"]) {
		try {
			lib = open(name);
			break;
		} catch {}
	}
	if (!lib) throw new Error("overlay: cannot load libc to read overlay xattrs");
	const sym = lib.symbols;
	const cstr = (s: string) => Buffer.from(`${s}\0`);
	const get = (file: string, name: string) => {
		const buf = Buffer.alloc(64);
		const f = cstr(file);
		const n = cstr(name);
		const len = Number(sym.lgetxattr(ptr(f), ptr(n), ptr(buf), buf.length));
		return len < 0 ? undefined : buf.toString("utf8", 0, len);
	};
	// Overlay xattrs come in the user. namespace when mounted in a user namespace (bwrap), trusted. otherwise.
	ffiXattr = (file, name) => get(file, name) ?? (name.startsWith("user.") ? get(file, `trusted.${name.slice(5)}`) : undefined);
	return ffiXattr;
}

/** A reader asked for user.overlay.<key> answers for the namespace the overlay used (the bun:ffi reader also tries trusted.). */
const overlayAttr = (x: GetXattr, file: string, key: "opaque" | "whiteout") => x(file, `user.overlay.${key}`);

/** Exported for tests that drive one pass directly. */
export class OverlayApply {
	readonly res: ApplyResult = { applied: [], held: [], conflicts: [] };
	/** Links from the upper, applied in a last pass (see links()). */
	readonly pending = new Map<string, string>();
	constructor(readonly root: string, readonly policy: BoxPolicy, readonly startedAt: Map<string, string>, readonly x: GetXattr) {}

	hold(p: string, op: "write" | "create") {
		this.res.held.push({ kind: "path", path: p, op });
	}
	exact(p: string) {
		return this.policy.allowExact.includes(p);
	}
	/** A read-only literal, or an existing file with a protected name. */
	readOnly(p: string) {
		return !this.exact(p) && (this.policy.readOnly.some((r) => atOrUnder(p, r)) || (this.named(p) && lstat(p) !== undefined));
	}
	named(p: string) {
		return under(p, this.root) && protectedRel(this.rel(p));
	}
	/** A read-only path, existing or not, lies strictly under p: replacing or removing p would move it. */
	aboveReadOnly(p: string) {
		return this.policy.readOnly.some((r) => under(r, p));
	}
	deniedName(p: string) {
		return !this.exact(p) && this.named(p);
	}
	rel(p: string) {
		return path.relative(this.root, p);
	}

	/** The real tree at dir holds a read-only, hidden, git-control or code-bearing path: removing or replacing it is held whole. */
	sensitiveTree(dir: string): boolean {
		const { readOnly, hidden, hiddenPatterns } = this.policy;
		if (this.aboveReadOnly(dir) || hidden.some((h) => atOrUnder(h, dir))) return true;
		const walk = (d: string): boolean => {
			if (SKIP_DIRS.has(path.basename(d))) return false;
			let entries: fs.Dirent[];
			try {
				entries = fs.readdirSync(d, { withFileTypes: true });
			} catch {
				return true;
			}
			for (const e of entries) {
				const p = path.join(d, e.name);
				if (e.name === ".git" || codeBearingName(this.rel(p)) || hiddenPatterns.some((re) => re.test(e.name)) || readOnly.includes(p)) return true;
				if (e.isDirectory() && walk(p)) return true;
			}
			return false;
		};
		return codeBearingName(this.rel(dir)) || walk(dir);
	}

	/** rel changed on the real side since the run started: record it and report true. Paths startedAt lacks are not checked. */
	conflict(rel: string): boolean {
		const want = this.startedAt.get(rel);
		if (want === undefined || hashAt(path.join(this.root, rel)) === want) return false;
		this.res.conflicts.push(path.join(this.root, rel));
		return true;
	}
	subtreeConflict(rel: string): boolean {
		let hit = false;
		for (const k of this.startedAt.keys()) if (k.startsWith(`${rel}/`) && this.conflict(k)) hit = true;
		return hit;
	}

	/** Every dir from the root down to p's parent is a real dir, checked with lstat, so no write goes through a link. */
	parentOk(p: string): boolean {
		for (let d = path.dirname(p); ; d = path.dirname(d)) {
			if (!lstat(d)?.isDirectory()) return false;
			if (d === this.root) return true;
			if (!under(d, this.root)) return false;
		}
	}

	/**
	 * Resolves target as a link at dst would, one component at a time against the real disk, with the links in `pending`
	 * standing in for whatever is on disk at their paths. Each link met is followed (so "link/.." goes to the link target's
	 * parent), with a hop limit. ok is false when any step leaves the root; an absolute target must spell out the root.
	 * used lists every link path followed.
	 */
	resolve(dst: string, target: string, pending: Map<string, string>): { ok: boolean; used: string[] } {
		const root = this.root;
		const used: string[] = [];
		const queue: string[] = [];
		let cur = path.dirname(dst);
		const enter = (t: string): boolean => {
			if (path.isAbsolute(t)) {
				if (t !== root && !t.startsWith(`${root}/`)) return false;
				cur = root;
				t = t.slice(root.length);
			}
			queue.unshift(...t.split("/"));
			return true;
		};
		const linkAt = (p: string): string | undefined => {
			if (pending.has(p)) return pending.get(p);
			return lstat(p)?.isSymbolicLink() ? fs.readlinkSync(p) : undefined;
		};
		if (!enter(target)) return { ok: false, used };
		let hops = 0;
		try {
			while (queue.length) {
				const c = queue.shift() as string;
				if (c === "" || c === ".") continue;
				if (c === "..") cur = path.dirname(cur);
				else {
					const next = path.join(cur, c);
					const t = linkAt(next);
					if (t !== undefined) {
						used.push(next);
						if (++hops > 40 || !enter(t)) return { ok: false, used };
						continue;
					}
					cur = next;
				}
				if (!atOrUnder(cur, root)) return { ok: false, used };
			}
		} catch {
			return { ok: false, used };
		}
		return { ok: true, used };
	}

	/** Real links already in the root, found without following links. Only scanned when a new link is about to land. */
	realLinks(): string[] {
		const out: string[] = [];
		const walk = (d: string) => {
			let entries: fs.Dirent[];
			try {
				entries = fs.readdirSync(d, { withFileTypes: true });
			} catch {
				return;
			}
			for (const e of entries) {
				const p = path.join(d, e.name);
				if (e.isSymbolicLink()) out.push(p);
				else if (e.isDirectory()) walk(p);
			}
		};
		walk(this.root);
		return out;
	}

	/**
	 * First check, before anything lands: drops pending links until every link left, and every real link that resolved
	 * inside the root before, stays inside with the pending links in place. A real link is checked by its on-disk target
	 * even where a replacement is pending (that replacement may still be held). A real link that would escape drops the
	 * pending links it went through. Dropping a link changes how others resolve, so this repeats to a fixed point.
	 */
	settle(set: Map<string, string>, baseline: Map<string, string>) {
		for (let changed = true; changed; ) {
			changed = false;
			for (const [dst, t] of set) {
				if (this.resolve(dst, t, set).ok) continue;
				set.delete(dst);
				this.hold(dst, "write");
				changed = true;
			}
			for (const [e, t] of baseline) {
				const r = this.resolve(e, t, set);
				if (r.ok) continue;
				for (const u of r.used.filter((u) => u !== e && set.has(u))) {
					set.delete(u);
					this.hold(u, "write");
					changed = true;
				}
			}
		}
	}

	/**
	 * Final check, on the real disk after landing: every link now in the root is walked. A landed link that escapes is
	 * removed and held. A pre-existing link (same path and target as before, and inside then) that now escapes removes
	 * and holds the landed links it goes through; the user's own links are never changed. Repeats to a fixed point.
	 */
	verifyDisk(landed: Set<string>, baseline: Map<string, string>) {
		// A link that cannot be removed stays on disk: the walk goes on, and an other wall says so, so the caller can fail closed.
		const unland = (p: string) => {
			landed.delete(p);
			try {
				this.removeLink(p);
			} catch (e) {
				this.res.held.push({ kind: "other", text: `could not remove escaping link ${p}: ${(e as Error).message}` });
				return;
			}
			this.res.applied = this.res.applied.filter((a) => a !== p);
			this.hold(p, "write");
		};
		for (let changed = true; changed; ) {
			changed = false;
			for (const l of this.realLinks()) {
				const t = fs.readlinkSync(l);
				const r = this.resolve(l, t, new Map());
				if (r.ok) continue;
				if (landed.has(l)) {
					unland(l);
					changed = true;
				} else if (baseline.get(l) === t) {
					for (const u of r.used.filter((u) => landed.has(u))) {
						unland(u);
						changed = true;
					}
				}
			}
		}
	}

	/**
	 * Last pass: links land only after every other change, as a set that is checked together (links checked one by one
	 * could team up: a -> b/../x with b -> .). Then every link on the final disk is checked again.
	 */
	links() {
		if (!this.pending.size) return;
		const set = new Map(this.pending);
		// Real links that resolve inside the root now, by path and on-disk target, including ones a pending link would replace.
		const baseline = new Map<string, string>();
		for (const l of this.realLinks()) {
			const t = fs.readlinkSync(l);
			if (this.resolve(l, t, new Map()).ok) baseline.set(l, t);
		}
		this.settle(set, baseline);
		const landed = new Set<string>();
		for (const [dst, target] of set) {
			try {
				if (this.landLink(dst, target)) landed.add(dst);
			} catch (e) {
				this.res.held.push({ kind: "other", text: `could not apply ${dst}: ${(e as Error).message}` });
			}
		}
		this.verifyDisk(landed, baseline);
	}

	landLink(dst: string, target: string): boolean {
		if (!this.parentOk(dst)) {
			this.hold(dst, "write");
			return false;
		}
		const real = lstat(dst);
		if (real ? !this.clear(dst, real) : this.goneConflict(dst)) return false;
		withWritableParent(dst, () => {
			const tmp = path.join(path.dirname(dst), `.pi-guard-apply-${randomBytes(6).toString("hex")}`);
			fs.symlinkSync(target, tmp);
			fs.renameSync(tmp, dst);
		});
		this.res.applied.push(dst);
		return true;
	}

	/** Removes a link this apply landed. */
	removeLink(p: string): void {
		withWritableParent(p, () => fs.unlinkSync(p));
	}

	/** dst is missing on the real side: it, or a file under it, existed when the run started and was deleted since. */
	goneConflict(dst: string): boolean {
		const rel = this.rel(dst);
		const self = this.conflict(rel);
		return this.subtreeConflict(rel) || self;
	}

	/** Clears the real path at dst before a replacement. False when the replacement is held or conflicts. */
	clear(dst: string, real: fs.Stats): boolean {
		if (real.isDirectory()) {
			if (this.sensitiveTree(dst)) {
				this.hold(dst, "write");
				return false;
			}
			if (this.subtreeConflict(this.rel(dst))) return false;
			fs.rmSync(dst, { recursive: true, force: true });
		} else {
			if (this.conflict(this.rel(dst))) return false;
			fs.unlinkSync(dst);
		}
		return true;
	}

	/** Applies each entry of upDir. One entry's I/O failure becomes a wall and the walk goes on. */
	dir(upDir: string, realDir: string) {
		// The upper tree is the guard's own and the box is gone: open it up so modes like 000 can still be read.
		fs.chmodSync(upDir, 0o700);
		for (const name of fs.readdirSync(upDir).sort()) {
			const dst = path.join(realDir, name);
			try {
				this.entry(path.join(upDir, name), dst);
			} catch (e) {
				this.res.held.push({ kind: "other", text: `could not apply ${dst}: ${(e as Error).message}` });
			}
		}
	}

	entry(up: string, dst: string) {
		const u = fs.lstatSync(up);
		if (!this.parentOk(dst)) return this.hold(dst, "write");
		const real = lstat(dst);
		const isWhiteout = (u.isCharacterDevice() && u.rdev === 0) || (u.isFile() && u.size === 0 && overlayAttr(this.x, up, "whiteout") !== undefined);
		if (isWhiteout) return this.remove(dst, real);
		if (u.isDirectory()) return this.mkdir(up, u, dst, real);
		if (u.isFile() || u.isSymbolicLink()) return this.put(up, u, dst, real);
		this.res.held.push({ kind: "other", text: `unsupported file type in the box: ${dst}` });
	}

	remove(dst: string, real: fs.Stats | undefined) {
		if (!real) return;
		if (this.readOnly(dst)) return this.hold(dst, "write");
		if (!this.clear(dst, real)) return;
		this.res.applied.push(dst);
	}

	mkdir(up: string, u: fs.Stats, dst: string, real: fs.Stats | undefined) {
		const opaque = overlayAttr(this.x, up, "opaque") === "y";
		if (real?.isDirectory() && !opaque) {
			// A plain upper dir only holds changes below it, unless its mode changed.
			const chmod = perm(u) !== perm(real);
			if (chmod && this.readOnly(dst)) return this.hold(dst, "write");
			// Write into it with u+wx for the walk, then set the final mode: the box may have done chmod u+w, write, chmod u-w.
			if ((real.mode & 0o300) !== 0o300) fs.chmodSync(dst, perm(real) | 0o300);
			try {
				this.dir(up, dst);
			} finally {
				fs.chmodSync(dst, chmod ? perm(u) : perm(real));
			}
			if (chmod) this.res.applied.push(dst);
			return;
		}
		if (real?.isSymbolicLink()) return this.hold(dst, "write");
		if (this.readOnly(dst)) return this.hold(dst, "write");
		if (!real && (this.deniedName(dst) || this.aboveReadOnly(dst))) return this.hold(dst, "create");
		if (real ? !this.clear(dst, real) : this.goneConflict(dst)) return;
		fs.mkdirSync(dst, 0o700);
		this.res.applied.push(dst);
		try {
			this.dir(up, dst);
		} finally {
			fs.chmodSync(dst, perm(u));
		}
	}

	put(up: string, u: fs.Stats, dst: string, real: fs.Stats | undefined) {
		const link = u.isSymbolicLink();
		const target = link ? fs.readlinkSync(up) : undefined;
		if (!link && (u.mode & 0o400) === 0) fs.chmodSync(up, perm(u) | 0o400);
		const data = link ? undefined : readNoFollow(up);
		if (real && !real.isDirectory()) {
			const same = link
				? real.isSymbolicLink() && fs.readlinkSync(dst) === target
				: real.isFile() && perm(real) === perm(u) && hashAt(dst) === blobHash(data as Buffer);
			if (same) return;
		}
		if (this.readOnly(dst)) return this.hold(dst, "write");
		if (!real && this.deniedName(dst)) return this.hold(dst, "create");
		if (link) {
			this.pending.set(dst, target as string);
			return;
		}
		if (real ? !this.clear(dst, real) : this.goneConflict(dst)) return;
		const tmp = path.join(path.dirname(dst), `.pi-guard-apply-${randomBytes(6).toString("hex")}`);
		const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
		try {
			fs.writeSync(fd, data as Buffer);
			fs.fchmodSync(fd, perm(u));
		} finally {
			fs.closeSync(fd);
		}
		fs.renameSync(tmp, dst);
		this.res.applied.push(dst);
	}
}

/** Runs fn with u+wx on p's parent, then restores its mode: a dir the walk made may already carry a read-only mode. */
function withWritableParent(p: string, fn: () => void): void {
	const parent = path.dirname(p);
	const mode = fs.lstatSync(parent).mode & 0o777;
	const open = (mode & 0o300) !== 0o300;
	if (open) fs.chmodSync(parent, mode | 0o300);
	try {
		fn();
	} finally {
		if (open) fs.chmodSync(parent, mode);
	}
}

function readNoFollow(p: string): Buffer {
	const fd = fs.openSync(p, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
	try {
		return fs.readFileSync(fd);
	} finally {
		fs.closeSync(fd);
	}
}

/**
 * Applies the changes in o.upper to o.root. A whiteout deletes; an opaque dir replaces; a change at a read-only path, a
 * new file or dir with a protected name, a new dir above a read-only path, and the removal or replacement of a real tree
 * holding a read-only, hidden, git-control or code-bearing path are held as walls. A path whose real blob id no longer
 * matches startedAt (rel → git blob id at run start, "" for absent) is left alone and listed in conflicts.
 */
export async function applyOverlay(o: { root: string; upper: string }, policy: BoxPolicy, startedAt: Map<string, string>): Promise<ApplyResult> {
	if (!lstat(o.upper)?.isDirectory() || !lstat(o.root)?.isDirectory()) return { applied: [], held: [], conflicts: [] };
	const a = new OverlayApply(o.root, policy, startedAt, await xattrReader(o.upper));
	a.dir(o.upper, o.root);
	a.links();
	return a.res;
}
