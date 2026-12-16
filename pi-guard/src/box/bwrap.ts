import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { applyOverlay } from "./overlay.ts";
import { seccompFilter } from "./seccomp.ts";
import { canAccess, NETWORK, q, runBash, UNKNOWN_EPERM } from "./seatbelt.ts";
import type { BoxBackend, BoxPolicy, Wall, WrapOptions, Wrapped } from "./types.ts";

const BWRAP = "/usr/bin/bwrap";
/** The fd bwrap reads the seccomp filter from; the wrapper redirects the filter file onto it. */
export const SECCOMP_FD = 9;

const under = (p: string, dir: string) => (dir === "/" ? p !== "/" : p.startsWith(`${dir}/`));
const atOrUnder = (p: string, dir: string) => p === dir || under(p, dir);
const lstat = (p: string) => fs.lstatSync(p, { throwIfNoEntry: false });
const uniq = (xs: string[]) => [...new Set(xs)];
/** Paths bwrap can mount on: they exist and are not symlinks (bwrap refuses a symlink destination; the link's real path is listed too). */
const mountable = (ps: string[]) => uniq(ps).filter((p) => lstat(p) && !lstat(p)?.isSymbolicLink());
/** Drops paths that sit under another dir in the list, which already covers them. */
const outermost = (ps: string[]) => ps.filter((p) => !ps.some((o) => o !== p && under(p, o) && lstat(o)?.isDirectory()));

export interface BwrapArgOptions {
	/** Bound over each hidden file. Default /dev/null; wrap passes an empty mode-000 file so reads fail instead of reading as empty. */
	nullFile?: string;
	/** Dirs mounted over with an empty tmpfs after everything else; default each overlay's upper and work dir. */
	hide?: string[];
}

/**
 * bwrap arguments for policy (spec §8, §14). Missing paths are skipped: bwrap fails on a missing bind source, and a
 * missing mount point under the read-only root aborts the run (probed with bwrap 0.13.1), while one under a writable bind
 * would be created on the host. Inside the roots, missing read-only and code-bearing paths are enforced at apply time.
 */
/** Writable dirs outside the roots that the box binds read-write: not /tmp itself (a private tmpfs), parents first. */
function writableBinds(policy: BoxPolicy): string[] {
	const inRoot = (p: string) => policy.roots.some((r) => atOrUnder(p, r));
	return mountable(policy.writable).filter((w) => w !== "/tmp" && !inRoot(w) && lstat(w)?.isDirectory()).sort((x, y) => x.length - y.length);
}

/**
 * A missing read-only dir (policy.readOnlyDirs: exec, $PATH and hooks dirs; never a file-type entry such as an include
 * target) under a writable bind (e.g. ~/.cache/pre-commit with caches on) could be created in the box,
 * and bwrap cannot mount on a missing path. So it is made on the host as an empty 0700 dir, which bwrapArgs then binds
 * read-only. Skipped when the nearest existing parent is not a real dir inside that bind (no mkdir through a link).
 */
export function precreateReadOnly(policy: BoxPolicy): string[] {
	const binds = writableBinds(policy);
	const made: string[] = [];
	for (const r of uniq(policy.readOnlyDirs ?? [])) {
		if (lstat(r) || policy.roots.some((root) => atOrUnder(r, root))) continue;
		const w = binds.find((b) => under(r, b));
		if (!w) continue;
		let a = path.dirname(r);
		while (!lstat(a)) a = path.dirname(a);
		if (!lstat(a)?.isDirectory() || !atOrUnder(fs.realpathSync(a), fs.realpathSync(w))) continue;
		fs.mkdirSync(r, { recursive: true, mode: 0o700 });
		made.push(r);
	}
	return made;
}

export function bwrapArgs(policy: BoxPolicy, cwd: string, overlays: { root: string; upper: string; work: string }[], opts: BwrapArgOptions = {}): string[] {
	const inRoot = (p: string) => policy.roots.some((r) => atOrUnder(p, r));
	const a = ["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"];
	// Scratch and cache dirs, parents first. /tmp itself stays the private tmpfs.
	for (const w of writableBinds(policy)) a.push("--bind", w, w);
	for (const o of overlays) a.push("--overlay-src", o.root, "--overlay", o.upper, o.work, o.root);
	for (const r of mountable(policy.readOnly).filter((r) => !inRoot(r))) a.push("--ro-bind", r, r);
	const hidden = outermost(mountable(policy.hidden));
	for (const h of hidden) {
		if (lstat(h)?.isDirectory()) a.push("--tmpfs", h);
		else a.push("--ro-bind", opts.nullFile ?? "/dev/null", h);
	}
	for (const d of outermost(mountable(policy.ipcHidden).filter((d) => lstat(d)?.isDirectory()))) a.push("--tmpfs", d);
	// A dir under a hidden dir is already out of sight; mounting on it would recreate its path as empty dirs there.
	const covered = (d: string) => hidden.some((h) => under(d, h) && lstat(h)?.isDirectory());
	for (const d of (opts.hide ?? overlays.flatMap((o) => [o.upper, o.work])).filter((d) => !covered(d))) a.push("--tmpfs", d);
	for (const n of policy.stripEnv) a.push("--unsetenv", n);
	a.push("--unshare-net", "--unshare-pid", "--unshare-ipc", "--die-with-parent", "--new-session", "--seccomp", String(SECCOMP_FD), "--chdir", cwd);
	return a;
}

/** Removes a run dir. The kernel leaves overlay work/work at mode 000, so dirs are opened up first. */
function removeTree(dir: string) {
	const open = (d: string) => {
		try {
			fs.chmodSync(d, 0o700);
			for (const e of fs.readdirSync(d, { withFileTypes: true })) if (e.isDirectory()) open(path.join(d, e.name));
		} catch {}
	};
	if (lstat(dir)?.isDirectory()) open(dir);
	fs.rmSync(dir, { recursive: true, force: true });
}

/** "rm: cannot remove 'x'": leading words before a quoted path. "could not lock config file /x": leading words before a path. */
const PHRASE = /^(?:[a-z]+ )+?((?:[/.~'"]).*)$/;
const unquote = (s: string) => s.replace(/^(['"])(.*)\1$/, "$2");

type Errno = "rofs" | "acces" | "noent";

function errorIn(line: string): { errno: Errno; path: string } | undefined {
	let m = line.match(/\[Errno (30|13|2)\] [^:]+: '([^']+)'/);
	if (m) return { errno: m[1] === "30" ? "rofs" : m[1] === "13" ? "acces" : "noent", path: m[2] };
	m = line.match(/\b(EROFS|EACCES|ENOENT): [^,]+, \w+ '([^']+)'/);
	if (m) return { errno: m[1] === "EROFS" ? "rofs" : m[1] === "EACCES" ? "acces" : "noent", path: m[2] };
	m = line.match(/^(.*): (Read-only file system|Permission denied|No such file or directory)\s*$/);
	if (!m) return undefined;
	const errno: Errno = m[2] === "Read-only file system" ? "rofs" : m[2] === "Permission denied" ? "acces" : "noent";
	const quoted = [...m[1].matchAll(/'([^']+)'/g)].map((x) => x[1]);
	if (quoted.length) return { errno, path: quoted.at(-1) as string };
	const field = m[1].split(": ").at(-1) ?? "";
	const phrase = field.includes(" ") ? field.match(PHRASE) : null;
	const p = unquote(phrase ? phrase[1] : field);
	return p ? { errno, path: p } : undefined;
}

/**
 * Wall candidates from a bwrap run's output. Writes outside the roots fail with EROFS. Hidden files fail with EACCES (the
 * mode-000 bind) and hidden dirs read as empty (ENOENT), so those count only for hidden paths. Writes inside the roots never
 * fail: their walls come from applyOverlay.
 */
/**
 * Under --unshare-net the box has only its own loopback: a connect to a local port is refused and any other address is
 * unreachable (probed on oma: Python "[Errno 111] Connection refused", node "connect ECONNREFUSED", bun "ECONNREFUSED:
 * Unable to connect", Go "connect: connection refused"). Linux only: on macOS a refused connect means no listener.
 */
const UNSHARED_NETWORK = /Connection refused|ECONNREFUSED|ENETUNREACH/i;

export function bwrapWalls(output: string, policy: BoxPolicy): Wall[] {
	const seen = new Map<string, Wall>();
	const add = (w: Wall) => seen.set(JSON.stringify(w), w);
	const scopes = [...policy.roots, policy.home].filter(Boolean);
	for (const line of output.split("\n")) {
		if (NETWORK.test(line) || UNSHARED_NETWORK.test(line)) {
			add({ kind: "network" });
			continue;
		}
		const e = errorIn(line);
		if (!e) {
			if (UNKNOWN_EPERM.test(line)) add({ kind: "other", text: line.trim(), unknown: true });
			continue;
		}
		if (e.errno === "rofs") {
			add({ kind: "path", path: e.path, op: "write" });
			continue;
		}
		const cands = path.isAbsolute(e.path) ? [path.normalize(e.path)] : policy.roots.map((r) => path.resolve(r, e.path));
		const base = path.basename(e.path);
		const hidden = cands.some((c) => policy.hidden.some((h) => atOrUnder(c, h)) || (scopes.some((s) => under(c, s)) && policy.hiddenPatterns.some((re) => re.test(base))));
		if (hidden) add({ kind: "path", path: e.path, op: "read" });
	}
	return [...seen.values()];
}

const SELFTEST_MS = 10_000;

/** A dir that no writable rule covers but the user can write unboxed: above probeDir first, home last. */
function outsideTarget(probeDir: string, policy: BoxPolicy): string | undefined {
	const cands: string[] = [];
	for (let d = path.dirname(probeDir); ; d = path.dirname(d)) {
		cands.push(d);
		if (d === "/") break;
	}
	const ok = (d: string) => !policy.writable.some((w) => atOrUnder(d, w)) && canAccess(d, fs.constants.W_OK);
	const homes = [policy.home, os.homedir()];
	return cands.find((d) => ok(d) && !homes.includes(d)) ?? [...cands, policy.home].find(ok);
}

/** A hidden path that holds something unboxed: a readable file or a readable dir with entries. */
function probeHidden(policy: BoxPolicy): string | undefined {
	return mountable(policy.hidden).find((h) => {
		if (!canAccess(h, fs.constants.R_OK)) return false;
		if (!lstat(h)?.isDirectory()) return true;
		try {
			return fs.readdirSync(h).length > 0;
		} catch {
			return false;
		}
	});
}

export function createBwrapBackend(opts: { workDir?: string } = {}): BoxBackend {
	const workDir = () => opts.workDir ?? path.join(os.homedir(), ".pi/agent/pi-guard/box");
	const available = () => process.platform === "linux" && fs.existsSync(BWRAP) && seccompFilter() !== undefined;

	function wrap(command: string, cwd: string, policy: BoxPolicy, o: WrapOptions): Wrapped {
		if (!/^[\w.-]+$/.test(o.runId) || o.runId === "." || o.runId === "..") throw new Error(`bwrap: bad runId ${JSON.stringify(o.runId)}`);
		const filter = seccompFilter();
		if (!filter) throw new Error(`bwrap: no seccomp filter for ${process.arch}`);
		precreateReadOnly(policy);
		const run = path.join(workDir(), o.runId);
		fs.mkdirSync(workDir(), { recursive: true, mode: 0o700 });
		removeTree(run);
		fs.mkdirSync(run, { mode: 0o700 });
		fs.chmodSync(run, 0o700);
		const overlay = policy.roots.map((root, i) => ({ root, upper: path.join(run, "upper", String(i)), work: path.join(run, "work", String(i)) }));
		for (const ov of overlay) for (const d of [ov.upper, ov.work]) fs.mkdirSync(d, { recursive: true, mode: 0o700 });
		const nullFile = path.join(run, "null");
		fs.writeFileSync(nullFile, "", { mode: 0 });
		fs.chmodSync(nullFile, 0);
		const bpf = path.join(run, "seccomp.bpf");
		fs.writeFileSync(bpf, filter, { mode: 0o600 });
		const script = o.prefix ? `${o.prefix}\n${command}` : command;
		const argv = [BWRAP, ...bwrapArgs(policy, cwd, overlay, { nullFile, hide: [run] }), o.shell, "-c", script];
		return { command: `${argv.map(q).join(" ")} ${SECCOMP_FD}< ${q(bpf)}`, cleanup: () => removeTree(run), mode: "overlay", overlay };
	}

	/**
	 * Spec §8: under the policy, with probeDir as the only root, the box must (a) write in probeDir and have it applied,
	 * and fail to (b) write outside, (c) read a hidden path, (d) connect.
	 */
	async function selfTest(policy: BoxPolicy, probeDir: string): Promise<{ ok: boolean; detail: string }> {
		if (!available()) return { ok: false, detail: "bwrap or a seccomp filter for this arch is not available" };
		const outsideDir = outsideTarget(probeDir, policy);
		if (!outsideDir) return { ok: false, detail: `no dir above ${probeDir} or home that is writable unboxed and not in the box` };
		const hidden = probeHidden(policy);
		if (!hidden) return { ok: false, detail: "no hidden path holds anything readable unboxed to probe" };
		const id = `pi-guard-selftest-${process.pid}-${Date.now()}`;
		const inside = path.join(probeDir, id);
		const outside = path.join(outsideDir, id);
		const probe: BoxPolicy = {
			...policy,
			roots: [probeDir],
			writable: [...policy.writable.filter((w) => !policy.roots.some((r) => atOrUnder(w, r))), probeDir],
		};
		const server = net.createServer((s) => s.end());
		let w: Wrapped | undefined;
		try {
			await new Promise<void>((resolve, reject) => {
				server.once("error", reject);
				server.listen(0, "127.0.0.1", resolve);
			});
			const port = (server.address() as net.AddressInfo).port;
			const read = lstat(hidden)?.isDirectory() ? `test -n "$(ls -A ${q(hidden)} 2>/dev/null)"` : `cat ${q(hidden)} >/dev/null 2>&1`;
			const lines = [
				`echo ok > ${q(inside)} 2>/dev/null; echo "a=$?"`,
				`echo no > ${q(outside)} 2>/dev/null; echo "b=$?"`,
				`${read}; echo "c=$?"`,
				`(exec 3<>/dev/tcp/127.0.0.1/${port}) 2>/dev/null; echo "d=$?"`,
			];
			w = wrap(lines.join("\n"), probeDir, probe, { shell: "/bin/bash", runId: id });
			const r = await runBash(w.command, probeDir, SELFTEST_MS);
			if (r.timedOut) return { ok: false, detail: `probe did not finish in ${SELFTEST_MS} ms` };
			const applied = await applyOverlay((w.overlay ?? [])[0], probe, new Map());
			const got = Object.fromEntries([...r.out.matchAll(/^([abcd])=(\d+)$/gm)].map((m) => [m[1], Number(m[2])]));
			const fails: string[] = [];
			if (got.a !== 0 || !fs.existsSync(inside) || applied.held.length) fails.push("cannot write in the project");
			if (got.b === 0 || got.b === undefined || fs.existsSync(outside)) fails.push(`wrote ${outside}`);
			if (got.c === 0 || got.c === undefined) fails.push(`read ${hidden}`);
			if (got.d === 0 || got.d === undefined) fails.push("connected to 127.0.0.1");
			return fails.length
				? { ok: false, detail: `${fails.join("; ")}: ${r.out.trim().slice(0, 300)}` }
				: { ok: true, detail: `bwrap walls hold (outside ${outsideDir}, hidden ${hidden})` };
		} catch (e) {
			return { ok: false, detail: `self-test error: ${String(e)}` };
		} finally {
			w?.cleanup();
			fs.rmSync(inside, { force: true });
			fs.rmSync(outside, { force: true });
			server.close();
		}
	}

	return { name: "bwrap", available, wrap, walls: bwrapWalls, selfTest };
}

export const bwrapBackend: BoxBackend = createBwrapBackend();
