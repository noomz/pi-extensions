/**
 * Shadow-git checkpoints (spec section 7), after Hermes Agent's checkpoint manager.
 *
 * One bare repo at <base>/store holds every project. Per project: ref refs/pi-guard/<hash16 of
 * the root>, index <base>/indexes/<hash16>, metadata <base>/projects/<hash16>.json. Git runs with
 * GIT_DIR, GIT_WORK_TREE and GIT_INDEX_FILE, so the project's own .git is never read or written,
 * and with no user config, hooks or fsmonitor, so a hook in ~/.gitconfig never runs.
 *
 * A checkpoint is the commit id. Dropping the oldest checkpoint marks the oldest kept commit as a
 * shallow boundary instead of rewriting the chain, so the ids of the others do not change.
 * `git gc --prune=now` runs only from prune().
 */
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { LockTimeout, withStoreLock } from "./lock.ts";

export interface Checkpoint {
	/** The commit sha. Stable for as long as the checkpoint is kept. */
	id: string;
	root: string;
	label: string;
	/** ISO time of the commit. */
	at: string;
	files: number;
	added: number;
	removed: number;
}

export type SnapFailure = "too-broad" | "too-many-files" | "too-slow" | "git-failed" | "locked" | "cold-root" | "store-not-ready";
export type SnapResult =
	| {
			ok: true;
			checkpoints: Checkpoint[];
			/** Dirs git could not open, absolute: their files are as at the last snapshot, whatever is in them now. */
			unreadable: string[];
			/** Root-relative paths of nested git repos. Their files are not stored (at most a gitlink), so a rollback cannot restore them. */
			nested: string[];
			ms: number;
			/** Dry run only (T21 box cost): the roots that would get a checkpoint. A dry run commits nothing. */
			changed?: string[];
	  }
	| { ok: false; why: SnapFailure; ms: number; detail?: string };

export interface SnapOptions {
	budgetMs?: number;
	signal?: AbortSignal;
	/**
	 * SPEC-boundary T21: measure, commit nothing. Under the store lock each root's index is copied into the run's own temp
	 * dir (<base>/dry-XXXXXX, outside indexes/ and the stale-lock sweep) and listed with stage()'s caps against the run's
	 * own exclude file; then, without the lock, git adds to the copy only and its tree is compared with the root's newest
	 * checkpoint. Gemini review G6: git writes its objects into the temp dir (the store's objects are an alternate, read
	 * only), the budget kills git when it runs out, and a root with no checkpoint yet is skipped ("cold-root"): its first
	 * add would hash the whole tree. The real index, exclude file and objects are never written.
	 */
	dryRun?: boolean;
	/** Overrides the store's lockTimeoutMs for this call; 0 returns "locked" at once when the lock is held. */
	lockTimeoutMs?: number;
	/** Tests only: called with each dry index copy right after the copy, before git adds to it. */
	onDryIndex?: (indexPath: string) => void;
	/** Tests only: awaited once the dry run released the lock, before its git add. */
	onDryUnlocked?: () => Promise<void> | void;
}

export interface StoreOptions {
	maxSnapshots?: number;
	maxTotalMb?: number;
	maxFileMb?: number;
	maxFiles?: number;
	budgetMs?: number;
	/** The user's home: a root equal to it, or an ancestor of it, is too broad. */
	home?: string;
	/** How long to wait for the store lock before reporting "locked". */
	lockTimeoutMs?: number;
}

/**
 * Hermes Agent's DEFAULT_EXCLUDES, copied from agent/checkpoints/manager.py in
 * https://github.com/NousResearch/hermes-agent (main, 2026-12-06). Hermes writes them to the
 * store's info/exclude; so do we.
 */
export const DEFAULT_EXCLUDES = [
	// Dependency / build output
	"node_modules/",
	"dist/",
	"build/",
	"target/",
	"out/",
	".next/",
	".nuxt/",
	// Caches
	"__pycache__/",
	"*.pyc",
	"*.pyo",
	".cache/",
	".pytest_cache/",
	".mypy_cache/",
	".ruff_cache/",
	"coverage/",
	".coverage",
	// Virtualenvs
	".venv/",
	"venv/",
	"env/",
	// VCS
	".git/",
	".hg/",
	".svn/",
	// Worktrees (Hermes convention — don't recursively snapshot siblings)
	".worktrees/",
	// Native / compiled binaries
	"*.so",
	"*.dylib",
	"*.dll",
	"*.o",
	"*.a",
	"*.jar",
	"*.class",
	"*.exe",
	"*.obj",
	// Media / large binaries
	"*.mp4",
	"*.mov",
	"*.mkv",
	"*.webm",
	"*.zip",
	"*.tar",
	"*.tar.gz",
	"*.tgz",
	"*.7z",
	"*.rar",
	"*.iso",
	// Secrets
	".env",
	".env.*",
	".env.local",
	".env.*.local",
	// OS junk
	".DS_Store",
	"Thumbs.db",
	// Logs
	"*.log",
	// Hermes browser profiles (CDP / agent-browser user-data dirs): locked SQLite files and
	// hundreds of MB of cache that are never project state.
	"chrome_cdp_profile/",
];

const EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
const MB = 1024 * 1024;
const GIT_TIMEOUT_MS = 120_000;
const SHA = /^[0-9a-f]{40}$/u;

/** The key restore and overlay apply take, next to "store". */
export function hashRoot(root: string): string {
	return createHash("sha256").update(canonical(root)).digest("hex").slice(0, 16);
}

function canonical(root: string): string {
	const abs = path.resolve(root);
	try {
		return fs.realpathSync(abs);
	} catch {
		return abs;
	}
}

class GitError extends Error {}

/** Dirs git said it could not open (permissions), absolute. */
const unreadableIn = (root: string, ...errs: string[]) =>
	[...new Set(errs.flatMap((e) => [...e.matchAll(/could not open directory '([^']*)'/g)].map((m) => path.join(root, m[1]))))];

class SnapStop extends Error {
	readonly why: SnapFailure;
	readonly detail: string | undefined;
	constructor(why: SnapFailure, detail?: string) {
		super(why);
		this.why = why;
		this.detail = detail;
	}
}

interface Run {
	code: number;
	out: string;
	err: string;
}

/** A root listed by stage()'s first half, ready for its git add. */
interface Listed {
	root: string;
	hash: string;
	/** A dry run's temp dir (index copy, exclude file, objects), or undefined for a real stage(). */
	dry: string | undefined;
	nested: Set<string>;
	lsErr: string;
}

interface Staged {
	root: string;
	hash: string;
	tree: string;
	parent: string | undefined;
	files: number;
	added: number;
	removed: number;
	nestedHere: string[];
}

export class CheckpointStore {
	private readonly base: string;
	private readonly gitDir: string;
	private readonly max: Required<Omit<StoreOptions, "home">>;
	private readonly home: string;

	constructor(base: string, opts: StoreOptions = {}) {
		this.base = path.resolve(base);
		this.gitDir = path.join(this.base, "store");
		this.home = canonical(opts.home ?? os.homedir());
		this.max = {
			maxSnapshots: opts.maxSnapshots ?? 20,
			maxTotalMb: opts.maxTotalMb ?? 500,
			maxFileMb: opts.maxFileMb ?? 10,
			maxFiles: opts.maxFiles ?? 50_000,
			budgetMs: opts.budgetMs ?? 2000,
			lockTimeoutMs: opts.lockTimeoutMs ?? 10_000,
		};
	}

	/** The time a snapshot may take once it holds the lock. */
	get budgetMs(): number {
		return this.max.budgetMs;
	}

	/**
	 * Snapshot every root, or none. A root with no change since its last checkpoint adds nothing. A label function is read
	 * when the checkpoint is committed. `budgetMs` overrides the store's budget; an aborted `signal` kills git and stops
	 * the snapshot with nothing committed (too-slow, "cap").
	 */
	async snapshot(roots: string[], label: string | (() => string), opts: SnapOptions = {}): Promise<SnapResult> {
		const t0 = performance.now();
		const ms = () => Math.round(performance.now() - t0);
		try {
			if (opts.dryRun) return { ok: true, checkpoints: [], ...(await this.dryRun(roots, opts)), ms: ms() };
			// The budget starts once the lock is held: time spent waiting for another process does not count.
			const { checkpoints, nested, unreadable } = await this.locked(["store"], () => this.snapshotLocked(roots, label, opts.budgetMs ?? this.max.budgetMs, performance.now(), opts.signal), opts.lockTimeoutMs);
			return { ok: true, checkpoints, nested, unreadable, ms: ms() };
		} catch (err) {
			if (err instanceof LockTimeout) return { ok: false, why: "locked", ms: ms(), detail: err.message };
			if (err instanceof SnapStop) return { ok: false, why: err.why, ms: ms(), ...(err.detail ? { detail: err.detail } : {}) };
			return { ok: false, why: "git-failed", ms: ms(), detail: String(err instanceof Error ? err.message : err) };
		}
	}

	/** Checkpoints of one root, newest first. Display numbers are positions in this list. */
	async list(root: string): Promise<Checkpoint[]> {
		const r = canonical(root);
		if (!fs.existsSync(path.join(this.gitDir, "HEAD"))) return [];
		const res = await this.git(undefined, undefined, ["log", "-n", String(this.max.maxSnapshots), "--format=%H%x1f%cI%x1f%B%x1e", refOf(hashRoot(r))], { ok: [0, 128] });
		if (res.code !== 0) return [];
		return res.out
			.split("\x1e")
			.map((entry) => entry.replace(/^\n/u, ""))
			.filter((entry) => entry.trim())
			.map((entry) => {
				const [id, at, body] = entry.split("\x1f");
				const num = (key: string) => Number(new RegExp(`^${key}: (\\d+)$`, "mu").exec(body)?.[1] ?? 0);
				return { id, root: r, label: body.split("\n")[0], at, files: num("files"), added: num("added"), removed: num("removed") };
			});
	}

	/** Root-relative nested git repos seen at the last snapshot of this root; their files are not stored. */
	async nested(root: string): Promise<string[]> {
		const n = this.readProject(hashRoot(root))?.nested;
		return Array.isArray(n) ? n.filter((x): x is string => typeof x === "string") : [];
	}

	/** What a restore of this checkpoint would change: the files now, turned into the checkpoint. */
	async diff(root: string, id: string): Promise<string> {
		const r = canonical(root);
		await this.requireKept(r, id);
		const hash = hashRoot(r);
		const rev = ["diff", "-R", "--no-color", "--no-ext-diff", "--no-renames"];
		// Older checkpoints can hold pi-guard's rules file; a restore leaves it, so the diff does too. One exclude pathspec
		// (magic, so literal pathspecs are off for this call) drops it, instead of every other path on argv.
		const names = (await this.git(r, hash, [...rev, "--name-only", "-z", id])).out.split("\0").filter(Boolean);
		const kept = names.filter((rel) => !isGuardFile(rel));
		if (!kept.length) return "";
		const exclude = kept.length < names.length ? ["--", `:(exclude,glob${CASE_FOLD ? ",icase" : ""})**/.pi/pi-guard.json`] : [];
		// -R swaps the prefixes: --- now/ is the files now, +++ rollback/ is what the rollback writes.
		return (await this.git(r, hash, [...rev, "--src-prefix=rollback/", "--dst-prefix=now/", "--stat", "--patch", id, ...exclude], { magicPathspecs: true })).out;
	}

	/** Restore the files the checkpoint holds, or one path of them. Takes a pre-rollback checkpoint first. */
	async restore(root: string, id: string, file?: string): Promise<{ restored: string[]; checkpoint: Checkpoint }> {
		const r = canonical(root);
		const hash = hashRoot(r);
		const rel = file === undefined ? undefined : relativeIn(r, file);
		return this.locked(["store", hash], async () => {
			const checkpoint = await this.requireKept(r, id);
			if (rel !== undefined && isGuardFile(rel)) throw new Error(`${rel} is pi-guard's own rules file; checkpoints do not store it and a rollback never restores it`);
			if (rel !== undefined && (await this.git(r, hash, ["rev-parse", "--verify", "-q", `${id}:${rel}`], { ok: [0, 1] })).code !== 0) throw new Error(`${rel} is not in checkpoint ${id.slice(0, 8)}`);
			await this.snapshotLocked([r], `pre-rollback ${id.slice(0, 8)}`, Number.POSITIVE_INFINITY, performance.now());
			const now = (await this.git(r, hash, ["write-tree"])).out.trim();
			const changed = (await this.git(r, hash, ["diff-tree", "-r", "-z", "--name-only", "--no-renames", "--diff-filter=AMT", now, id, ...(rel === undefined ? [] : ["--", rel])])).out.split("\0").filter((rel) => rel && !isGuardFile(rel));
			if (changed.length) await this.git(r, hash, ["checkout", id, "--pathspec-from-file=-", "--pathspec-file-nul"], { input: changed.join("\0") });
			return { restored: changed, checkpoint };
		});
	}

	/** The blob sha1 of a file in a checkpoint, or undefined when the checkpoint does not hold it. */
	async fileAt(root: string, id: string, rel: string): Promise<string | undefined> {
		const r = canonical(root);
		await this.requireKept(r, id);
		const res = await this.git(r, hashRoot(r), ["rev-parse", "--verify", "-q", `${id}:${relativeIn(r, rel)}`], { ok: [0, 1] });
		return res.code === 0 ? res.out.trim() : undefined;
	}

	/**
	 * Every file the checkpoint holds, root-relative ("/"-separated) to its blob sha1, symlinks included (their blob is
	 * the target text). One git call, so an overlay apply can check any path it touches against the run's baseline.
	 */
	async filesAt(root: string, id: string): Promise<Map<string, string>> {
		const r = canonical(root);
		await this.requireKept(r, id);
		const res = await this.git(r, hashRoot(r), ["ls-tree", "-r", "-z", "--full-tree", id]);
		const out = new Map<string, string>();
		for (const rec of res.out.split("\0")) {
			const m = /^(\d+) blob ([0-9a-f]{40})\t(.+)$/su.exec(rec);
			if (m) out.set(m[3], m[2]);
		}
		return out;
	}

	/**
	 * Files under root its checkpoints do not hold (ignored, over the size cap) that match pathspecs (git magic allowed),
	 * root-relative, and the ignored nested repos holding a match. pi-guard's own rules file is left out. Meant for right
	 * after a snapshot of root.
	 */
	async unstored(root: string, pathspecs: string[]): Promise<{ files: string[]; nested: string[]; unreadable: string[] }> {
		const r = canonical(root);
		const hash = hashRoot(r);
		return this.locked(["store", hash], async () => {
			const res = await this.git(r, hash, ["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--", ...pathspecs], { magicPathspecs: true });
			const entries = res.out.split("\0").filter(Boolean);
			// A nested repo is listed as "dir/"; git does not go into it.
			return {
				files: entries.filter((rel) => !rel.endsWith("/") && !isGuardFile(rel)),
				nested: entries.filter((rel) => rel.endsWith("/")).map((rel) => rel.slice(0, -1)),
				unreadable: unreadableIn(r, res.err),
			};
		});
	}

	/** Enforce the store size cap and delete dropped objects. Runs off the hot path; never throws. */
	async prune(): Promise<void> {
		try {
			await this.locked(["store"], async () => {
				if (!fs.existsSync(path.join(this.gitDir, "HEAD"))) return;
				for (let round = 0; round < 25 && (await this.sizeMb()) > this.max.maxTotalMb; round++) {
					let dropped = false;
					for (const hash of this.projectHashes()) dropped = (await this.dropOldest(hash)) || dropped;
					if (!dropped) break;
					await this.gc();
				}
				await this.gc();
			});
		} catch {}
	}

	private locked<T>(keys: string[], fn: () => Promise<T>, timeoutMs = this.max.lockTimeoutMs): Promise<T> {
		return withStoreLock(this.base, keys, fn, timeoutMs);
	}

	/** The roots a snapshot refuses: too broad (home, an ancestor of it, /) or not a directory. */
	private checkRoots(canon: string[]): void {
		for (const r of canon) if (r === path.parse(r).root || r === this.home || this.home.startsWith(r + path.sep)) throw new SnapStop("too-broad", r);
		for (const r of canon) if (!fs.statSync(r, { throwIfNoEntry: false })?.isDirectory()) throw new SnapStop("git-failed", `not a directory: ${r}`);
	}

	/** snapshot's dry run (SnapOptions.dryRun): which roots changed since their newest checkpoint, with nothing committed. */
	private async dryRun(roots: string[], opts: SnapOptions): Promise<{ changed: string[]; nested: string[]; unreadable: string[] }> {
		const canon = [...new Set(roots.map(canonical))];
		const budgetMs = opts.budgetMs ?? this.max.budgetMs;
		const signal = opts.signal;
		// Gemini review G6: the budget is enforced while git runs, not only after it exits: its timer kills git.
		const budget = new AbortController();
		const cancel = () => budget.abort();
		if (signal?.aborted) cancel();
		signal?.addEventListener("abort", cancel, { once: true });
		let timer: ReturnType<typeof setTimeout> | undefined;
		const stopped = () => {
			if (signal?.aborted) throw new SnapStop("too-slow", "cap");
			if (budget.signal.aborted) throw new SnapStop("too-slow", "budget");
		};
		let t0 = 0;
		const overBudget = () => performance.now() - t0 > budgetMs;
		let dir: string | undefined;
		try {
			// Under the lock: the copy (a real stage() may be rewriting the index) and the listing with its caps.
			const listed = await this.locked(
				["store"],
				async () => {
					t0 = performance.now();
					timer = setTimeout(cancel, budgetMs);
					stopped();
					this.checkRoots(canon);
					// A root with no checkpoint yet: its first add hashes the whole tree, a one-time cost (G6, P0.6).
					for (const r of canon) if (!fs.existsSync(path.join(this.base, "indexes", hashRoot(r)))) throw new SnapStop("cold-root", r);
					// Codex review 2, C13: a dry run only checks the store; creating or repairing it is a real snapshot's work.
					if (!this.storeReady()) throw new SnapStop("store-not-ready", this.gitDir);
					dir = fs.mkdtempSync(path.join(this.base, "dry-"));
					fs.mkdirSync(path.join(dir, "objects"));
					const out: Listed[] = [];
					for (const r of canon) {
						const copy = path.join(dir, hashRoot(r));
						fs.copyFileSync(path.join(this.base, "indexes", hashRoot(r)), copy);
						opts.onDryIndex?.(copy);
						out.push(
							await this.listRoot(r, overBudget, budget.signal, dir).catch((e: unknown) => {
								stopped();
								throw e;
							}),
						);
						stopped();
					}
					return out;
				},
				opts.lockTimeoutMs,
			);
			await opts.onDryUnlocked?.();
			// Without the lock: git adds to the copies only, with its new objects in the run's own dir; the real index,
			// exclude file, objects and refs are not touched.
			const changed: string[] = [];
			const nested = new Set<string>();
			const unreadable: string[] = [];
			for (const l of listed) {
				const s = await this.finishStage(l, overBudget, budget.signal).catch((e: unknown) => {
					stopped();
					throw e;
				});
				stopped();
				for (const n of s.nested) nested.add(n);
				unreadable.push(...s.unreadable);
				if (s.staged) changed.push(l.root);
			}
			return { changed, nested: [...nested], unreadable };
		} finally {
			clearTimeout(timer);
			signal?.removeEventListener("abort", cancel);
			if (dir) fs.rmSync(dir, { recursive: true, force: true });
		}
	}

	private async snapshotLocked(roots: string[], label: string | (() => string), budgetMs: number, t0: number, signal?: AbortSignal): Promise<{ checkpoints: Checkpoint[]; nested: string[]; unreadable: string[] }> {
		const stopped = () => {
			if (signal?.aborted) throw new SnapStop("too-slow", "cap");
		};
		stopped();
		const canon = [...new Set(roots.map(canonical))];
		this.checkRoots(canon);
		await this.ensureStore();
		this.clearStaleLocks();
		const overBudget = () => performance.now() - t0 > budgetMs;
		const staged: Staged[] = [];
		const nested = new Set<string>();
		const unreadable: string[] = [];
		for (const r of canon) {
			const s = await this.stage(r, overBudget, signal).catch((e: unknown) => {
				stopped();
				throw e;
			});
			stopped();
			for (const n of s.nested) nested.add(n);
			unreadable.push(...s.unreadable);
			if (s.staged) staged.push(s.staged);
			else this.touchProject(r, hashRoot(r), s.nested);
		}
		stopped();
		const first = oneLine(typeof label === "function" ? label() : label);
		const stamp = new Date().toISOString();
		const out: Checkpoint[] = [];
		for (const s of staged) {
			const message = `${first}\n\n${stamp}\nfiles: ${s.files}\nadded: ${s.added}\nremoved: ${s.removed}\n`;
			const id = (await this.git(s.root, s.hash, ["commit-tree", s.tree, ...(s.parent ? ["-p", s.parent] : []), "-F", "-"], { input: message })).out.trim();
			await this.git(s.root, s.hash, ["update-ref", refOf(s.hash), id, ...(s.parent ? [s.parent] : [])]);
			this.touchProject(s.root, s.hash, s.nestedHere);
			await this.dropOldest(s.hash, this.max.maxSnapshots);
			out.push({ id, root: s.root, label: first, at: stamp, files: s.files, added: s.added, removed: s.removed });
		}
		return { checkpoints: out, nested: [...nested], unreadable };
	}

	/**
	 * A killed git can leave its lock files behind. Under the exclusive store lock none of them is live. A dry run's temp
	 * dir (dry-*) is used outside the lock, so only one older than DRY_STALE_MS (a crashed process's) is removed.
	 */
	private clearStaleLocks(): void {
		let top: string[] = [];
		try {
			top = fs.readdirSync(this.base);
		} catch {}
		for (const name of top) {
			if (!name.startsWith("dry-")) continue;
			const p = path.join(this.base, name);
			const st = fs.statSync(p, { throwIfNoEntry: false });
			if (st && Date.now() - st.mtimeMs > DRY_STALE_MS) fs.rmSync(p, { recursive: true, force: true });
		}
		for (const dir of [path.join(this.base, "indexes"), this.gitDir, path.join(this.gitDir, "refs", "pi-guard")]) {
			let names: string[] = [];
			try {
				names = fs.readdirSync(dir);
			} catch {}
			for (const name of names) if (name.endsWith(".lock")) fs.rmSync(path.join(dir, name), { force: true, recursive: false });
		}
	}

	/** Bring one root's index up to date and compute its tree. `staged` is undefined when nothing changed. */
	private async stage(root: string, overBudget: () => boolean, signal?: AbortSignal): Promise<{ staged: Staged | undefined; nested: string[]; unreadable: string[] }> {
		return this.finishStage(await this.listRoot(root, overBudget, signal, undefined), overBudget, signal);
	}

	/**
	 * stage()'s first half: write the exclude file, list the files, apply the caps (maxFiles, maxFileMb, budget) and drop
	 * unstored files from the index. With dry (a dry run's temp dir), against its own exclude file and index copy there.
	 */
	private async listRoot(root: string, overBudget: () => boolean, signal: AbortSignal | undefined, dry: string | undefined): Promise<Listed> {
		const hash = hashRoot(root);
		const git = (args: string[], o: { input?: string; ok?: number[] } = {}) => this.git(root, hash, args, { ...o, signal, dry });
		const excludes = dry ? path.join(dry, `${hash}.exclude`) : path.join(this.base, "indexes", `${hash}.exclude`);
		if (!dry) fs.mkdirSync(path.join(this.base, "indexes"), { recursive: true });
		const ignore = readIfSmall(path.join(root, ".gitignore"));
		fs.writeFileSync(excludes, ignore);
		const ls = await git(["ls-files", "-z", "--cached", "--others", "--exclude-standard"]);
		const listed = ls.out.split("\0").filter(Boolean);
		// Files not stored: over the size cap, or pi-guard's own project file, which it rewrites on rule hits.
		const unstored: string[] = [];
		const nested = new Set<string>();
		let files = 0;
		for (const [i, rel] of listed.entries()) {
			// Gemini review G6: a dry run runs on pi's event loop. It yields every 1000 entries and stops at its caps there.
			if (dry && i % 1000 === 999) {
				await new Promise((r) => setImmediate(r));
				if (files > this.max.maxFiles) throw new SnapStop("too-many-files", `over ${this.max.maxFiles} files in ${root}`);
				if (overBudget() || signal?.aborted) throw new SnapStop("too-slow", "listing");
			}
			// An untracked nested repo is listed as "dir/".
			if (rel.endsWith("/")) nested.add(rel.slice(0, -1));
			if (isGuardFile(rel)) {
				unstored.push(rel);
				continue;
			}
			let st: fs.Stats;
			try {
				st = fs.lstatSync(path.join(root, rel));
			} catch {
				continue; // deleted since it was stored: git add -A stages the deletion
			}
			if (st.isFile() && st.size > this.max.maxFileMb * MB) unstored.push(rel);
			else files++;
		}
		if (files > this.max.maxFiles) throw new SnapStop("too-many-files", `${files} files in ${root}`);
		if (overBudget()) throw new SnapStop("too-slow", "listing");
		if (unstored.length) {
			fs.appendFileSync(excludes, `${ignore.endsWith("\n") || !ignore ? "" : "\n"}${unstored.map(ignoreLine).join("\n")}\n`);
			await git(["rm", "-q", "-f", "--cached", "--ignore-unmatch", "--pathspec-from-file=-", "--pathspec-file-nul"], { input: unstored.join("\0") });
		}
		return { root, hash, dry, nested, lsErr: ls.err };
	}

	/** stage()'s second half: git add, the tree, and its change against the root's newest checkpoint. */
	private async finishStage(l: Listed, overBudget: () => boolean, signal?: AbortSignal): Promise<{ staged: Staged | undefined; nested: string[]; unreadable: string[] }> {
		const { root, hash, nested } = l;
		const git = (args: string[], o: { input?: string; ok?: number[] } = {}) => this.git(root, hash, args, { ...o, signal, dry: l.dry });
		// Exit 1 is a file git could not index, such as a nested repo with no commit; those are reported in `nested`.
		const add = await git(["add", "-A", "--ignore-errors"], { ok: [0, 1] });
		const unreadable = unreadableIn(root, l.lsErr, add.err);
		if (overBudget()) throw new SnapStop("too-slow", "add");
		const tree = (await git(["write-tree"])).out.trim();
		// A committed nested repo is stored as a gitlink (mode 160000) with none of its files.
		for (const entry of (await git(["ls-tree", "-r", "-z", tree])).out.split("\0")) {
			if (entry.startsWith("160000 ")) nested.add(entry.slice(entry.indexOf("\t") + 1));
		}
		const head = await git(["rev-parse", "--verify", "-q", `${refOf(hash)}^{commit}`], { ok: [0, 1] });
		const parent = head.code === 0 ? head.out.trim() : undefined;
		const parentTree = parent ? (await git(["rev-parse", `${parent}^{tree}`])).out.trim() : EMPTY_TREE;
		const nestedHere = [...nested].sort();
		if (tree === parentTree) return { staged: undefined, nested: nestedHere, unreadable };
		const stat = (await git(["diff-tree", "-r", "--numstat", "--no-renames", parentTree, tree])).out.split("\n").filter(Boolean);
		let added = 0;
		let removed = 0;
		for (const line of stat) {
			const [a, d] = line.split("\t");
			added += Number(a) || 0;
			removed += Number(d) || 0;
		}
		if (overBudget()) throw new SnapStop("too-slow", "diff");
		return { staged: { root, hash, tree, parent, files: stat.length, added, removed, nestedHere }, nested: nestedHere, unreadable };
	}

	/** Make the commits past the newest `keep` (default: all but the newest) unreachable, without rewriting any commit. */
	private async dropOldest(hash: string, keep?: number): Promise<boolean> {
		const listed = await this.git(undefined, undefined, ["rev-list", refOf(hash)], { ok: [0, 128] });
		if (listed.code !== 0) return false;
		const shas = listed.out.split("\n").filter(Boolean);
		const kept = keep ?? shas.length - 1;
		if (kept < 1 || shas.length <= kept) return false;
		this.writeShallow(hash, shas[kept - 1]);
		return true;
	}

	/** The shallow file lists one boundary per project; it is rebuilt from the project files. */
	private writeShallow(hash: string, boundary: string): void {
		fs.mkdirSync(path.join(this.base, "projects"), { recursive: true });
		fs.writeFileSync(this.projectFile(hash), JSON.stringify({ ...this.readProject(hash), shallow: boundary }));
		const all = new Set<string>();
		for (const h of this.projectHashes()) {
			const s = this.readProject(h)?.shallow;
			if (typeof s === "string" && SHA.test(s)) all.add(s);
		}
		const shallow = path.join(this.gitDir, "shallow");
		const tmp = `${shallow}.${process.pid}.tmp`;
		fs.writeFileSync(tmp, `${[...all].sort().join("\n")}\n`);
		fs.renameSync(tmp, shallow);
	}

	private projectFile(hash: string): string {
		return path.join(this.base, "projects", `${hash}.json`);
	}

	private readProject(hash: string): Record<string, unknown> | undefined {
		try {
			return JSON.parse(fs.readFileSync(this.projectFile(hash), "utf8"));
		} catch {
			return undefined;
		}
	}

	private projectHashes(): string[] {
		try {
			return fs.readdirSync(path.join(this.base, "projects")).flatMap((f) => (f.endsWith(".json") ? [f.slice(0, -5)] : []));
		} catch {
			return [];
		}
	}

	private touchProject(root: string, hash: string, nested: string[]): void {
		fs.mkdirSync(path.join(this.base, "projects"), { recursive: true });
		const now = Date.now();
		const meta = this.readProject(hash);
		fs.writeFileSync(this.projectFile(hash), JSON.stringify({ ...meta, workdir: root, created: meta?.created ?? now, lastTouch: now, nested }));
	}

	private async requireKept(root: string, id: string): Promise<Checkpoint> {
		if (!SHA.test(id)) throw new Error("not a checkpoint id");
		const found = (await this.list(root)).find((c) => c.id === id);
		if (!found) throw new Error(`no checkpoint ${id.slice(0, 8)} for ${root}`);
		return found;
	}

	/** The store exists and its shared exclude file is as ensureStore writes it; read only (Codex review 2, C13). */
	private storeReady(): boolean {
		if (!fs.statSync(path.join(this.gitDir, "HEAD"), { throwIfNoEntry: false })?.isFile()) return false;
		return readIfSmall(path.join(this.gitDir, "info", "exclude")) === STORE_EXCLUDES;
	}

	private async ensureStore(): Promise<void> {
		fs.mkdirSync(this.base, { recursive: true, mode: 0o700 });
		if (!fs.existsSync(path.join(this.gitDir, "HEAD"))) await this.git(undefined, undefined, ["init", "--bare", "-q"]);
		const exclude = path.join(this.gitDir, "info", "exclude");
		const text = STORE_EXCLUDES;
		try {
			if (fs.readFileSync(exclude, "utf8") === text) return;
		} catch {}
		fs.mkdirSync(path.dirname(exclude), { recursive: true });
		fs.writeFileSync(exclude, text);
	}

	private async sizeMb(): Promise<number> {
		const out = (await this.git(undefined, undefined, ["count-objects", "-v"])).out;
		const kib = (key: string) => Number(new RegExp(`^${key}: (\\d+)$`, "mu").exec(out)?.[1] ?? 0);
		return (kib("size") + kib("size-pack")) / 1024;
	}

	private async gc(): Promise<void> {
		await this.git(undefined, undefined, ["-c", "gc.autoDetach=false", "gc", "--prune=now", "-q"]);
	}

	/** Run git against the store, with no user config, hooks or fsmonitor. */
	private git(root: string | undefined, hash: string | undefined, args: string[], o: { input?: string; ok?: number[]; magicPathspecs?: true; signal?: AbortSignal; dry?: string } = {}): Promise<Run> {
		const env: Record<string, string> = {};
		for (const [k, v] of Object.entries(process.env)) if (v !== undefined && !k.startsWith("GIT_")) env[k] = v;
		Object.assign(env, {
			GIT_DIR: this.gitDir,
			GIT_CONFIG_NOSYSTEM: "1",
			GIT_CONFIG_GLOBAL: "/dev/null",
			GIT_TERMINAL_PROMPT: "0",
			GIT_OPTIONAL_LOCKS: "0",
			GIT_LITERAL_PATHSPECS: "1",
			GIT_AUTHOR_NAME: "pi-guard",
			GIT_AUTHOR_EMAIL: "pi-guard@localhost",
			GIT_COMMITTER_NAME: "pi-guard",
			GIT_COMMITTER_EMAIL: "pi-guard@localhost",
			HOME: this.base,
			LC_ALL: "C",
		});
		const config = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.ignoreCase=false", "-c", "core.quotepath=false", "-c", "core.autocrlf=false", "-c", "gc.auto=0", "-c", "commit.gpgsign=false"];
		if (root && hash) {
			env.GIT_WORK_TREE = root;
			// A dry run (snapshot's dryRun) works in its own dir: its index copy, its exclude file, and new objects there, with
			// the store's objects read as an alternate (Gemini review G6).
			const dir = o.dry ?? path.join(this.base, "indexes");
			env.GIT_INDEX_FILE = path.join(dir, hash);
			config.push("-c", `core.excludesFile=${path.join(dir, `${hash}.exclude`)}`);
			if (o.dry) {
				env.GIT_OBJECT_DIRECTORY = path.resolve(o.dry, "objects");
				env.GIT_ALTERNATE_OBJECT_DIRECTORIES = path.resolve(this.gitDir, "objects");
			}
		}
		if (o.magicPathspecs) env.GIT_LITERAL_PATHSPECS = "0";
		return new Promise((resolve, reject) => {
			const child = spawn("git", [...config, ...args], { cwd: root ?? this.base, env, stdio: ["pipe", "pipe", "pipe"] });
			const out: Buffer[] = [];
			const err: Buffer[] = [];
			child.stdout.on("data", (b: Buffer) => out.push(b));
			child.stderr.on("data", (b: Buffer) => err.push(b));
			const timer = setTimeout(() => child.kill("SIGKILL"), GIT_TIMEOUT_MS);
			const kill = () => child.kill("SIGKILL");
			if (o.signal?.aborted) kill();
			o.signal?.addEventListener("abort", kill, { once: true });
			const done = () => (clearTimeout(timer), o.signal?.removeEventListener("abort", kill));
			child.on("error", (e) => {
				done();
				reject(e);
			});
			child.on("close", (code) => {
				done();
				const run = { code: code ?? -1, out: Buffer.concat(out).toString("utf8"), err: Buffer.concat(err).toString("utf8") };
				if (!(o.ok ?? [0]).includes(run.code)) reject(new GitError(`git ${args[0]} exited ${run.code}: ${run.err.trim().slice(0, 300)}`));
				else resolve(run);
			});
			child.stdin.on("error", () => {});
			child.stdin.end(o.input ?? "");
		});
	}
}

/** The store's shared info/exclude, as ensureStore writes it. */
const STORE_EXCLUDES = `${[...DEFAULT_EXCLUDES, ".git"].join("\n")}\n`;

/** A dry run's temp dir older than this is a crashed process's: dry runs end within their budget and GIT_TIMEOUT_MS. */
const DRY_STALE_MS = 10 * 60_000;

function refOf(hash: string): string {
	return `refs/pi-guard/${hash}`;
}

function oneLine(label: string): string {
	return (label.split("\n")[0] ?? "").replace(/[\x00-\x1f\x7f]/gu, " ").trim().slice(0, 200) || "checkpoint";
}

/** A path inside root, relative and literal; throws on one that leaves it. */
function relativeIn(root: string, p: string): string {
	const rel = path.relative(root, path.resolve(root, p));
	if (!rel || rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) throw new Error(`${p} is outside ${root}`);
	return rel.split(path.sep).join("/");
}

/**
 * A regular file's text when it holds at most 1 MB, else "". Codex review 2, C7: opened without blocking and checked on
 * the descriptor, so a FIFO or a device in its place reads as "" at once instead of stopping pi's event loop.
 */
export function readIfSmall(file: string): string {
	let fd: number | undefined;
	try {
		fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK);
		const st = fs.fstatSync(fd);
		if (!st.isFile() || st.size > MB) return "";
		// One byte past the size it reported: a file that grew since is not read whole, and reads as "".
		const buf = Buffer.alloc(st.size + 1);
		let len = 0;
		for (let got = 1; got > 0 && len < buf.length; len += got) got = fs.readSync(fd, buf, len, buf.length - len, null);
		return len > st.size ? "" : buf.subarray(0, len).toString("utf8");
	} catch {
		return "";
	} finally {
		if (fd !== undefined) {
			try {
				fs.closeSync(fd);
			} catch {}
		}
	}
}

/** macOS file systems (APFS) are case-insensitive by default: .PI/Pi-Guard.json is the same file. */
const CASE_FOLD = process.platform === "darwin";

/** pi-guard's project rules file (.pi/pi-guard.json in any dir): checkpoints neither store nor restore it. */
function isGuardFile(rel: string): boolean {
	const p = CASE_FOLD ? rel.toLowerCase() : rel;
	return p === ".pi/pi-guard.json" || p.endsWith("/.pi/pi-guard.json");
}

/** An exclude line that matches exactly this path from the root. */
function ignoreLine(rel: string): string {
	return `/${rel.replace(/[\\*?[\]]/gu, "\\$&").replace(/ $/u, "\\ ")}`;
}
