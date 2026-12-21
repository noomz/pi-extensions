import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import { codeBearingFilenames, protectedRel, settingsDirectories } from "../code-bearing.ts";
import { scratchEnv } from "./scratch.ts";
import type { BoxBackend, BoxPolicy, BoxShell, Denial, DenialWatch, Wall, WrapOptions, Wrapped } from "./types.ts";

const SANDBOX_EXEC = "/usr/bin/sandbox-exec";
/**
 * The Mach services a boxed run may reach, and the tool that needed each: what kitty, herdr, AeroSpace, collie,
 * pi-ask-user and everyday tools looked up under the box (logged 2026-12-10), minus those that act for the caller
 * (LaunchServices, coreservicesd, Spotlight's mds, distributed notifications, and cfprefsd, which writes preference files
 * outside the box: review 12). The workflows give the same results without them (measured). Everything else is denied.
 */
export const MACH_ALLOWED: readonly (readonly [name: string, usedBy: string])[] = [
	["com.apple.SystemConfiguration.configd", "rustup, cargo, curl"],
	["com.apple.system.notification_center", "git, make, bun, python3"],
	["com.apple.system.opendirectoryd.libinfo", "swift-package, xcode-select"],
	["com.apple.system.opendirectoryd.membership", "make, clang, xcrun"],
	["com.apple.logd", "bun, make, clang, ld"],
	["com.apple.diagnosticd", "make, clang, ld"],
	["com.apple.analyticsd", "ld, codesign"],
	["com.apple.FSEvents", "clang-stat-cache"],
	["com.apple.security.syspolicy", "codesign"],
	["com.apple.security.syspolicy.exec", "swift-package"],
];

/** Helpers that act outside the box through launchd or Apple events (spec §8). */
export const EXEC_DENIED = ["/usr/bin/open", "/usr/bin/osascript", "/bin/launchctl", "/usr/bin/security"];
/**
 * Devices a plain shell writes to. A probe showed `> /dev/stderr`, `tee /dev/stdout`, process substitution (/dev/fd/N)
 * and /dev/tty all fail under (deny file-write*) with only /dev/null allowed. /dev/fd only reopens fds the process already has.
 */
const DEVICES = ['(literal "/dev/null")', '(literal "/dev/stdout")', '(literal "/dev/stderr")', '(literal "/dev/tty")', '(subpath "/dev/fd")'];

/** An SBPL string literal. */
const str = (s: string) => `"${s.replace(/[\\"]/g, (c) => `\\${c}`)}"`;
/** s matched literally inside a Seatbelt regex. */
const reLit = (s: string) => s.replace(/[.[\]()*+?{}|^$\\]/g, (c) => `\\${c}`);
/** A case-insensitive Seatbelt regex for name: Seatbelt regexes have no flag for it. */
const reFold = (name: string) => [...name].map((c) => (c.toLowerCase() !== c.toUpperCase() ? `[${c.toLowerCase()}${c.toUpperCase()}]` : reLit(c))).join("");
const under = (p: string, dir: string) => dir === "/" ? p !== "/" : p.startsWith(`${dir}/`);
const atOrUnder = (p: string, dir: string) => p === dir || under(p, dir);

/** One JS basename regex body (no anchors) in Seatbelt ERE: `.` stays inside one path component, `\\w` is spelled out. */
function translate(src: string): string {
	let out = "";
	let inClass = false;
	for (let i = 0; i < src.length; i++) {
		const c = src[i];
		if (c === "\\") {
			const n = src[++i];
			if (n === "w") out += inClass ? "A-Za-z0-9_" : "[A-Za-z0-9_]";
			else if (n === "d") out += inClass ? "0-9" : "[0-9]";
			else if (/[.[\]()*+?{}|^$\\/-]/.test(n)) out += `\\${n}`;
			else throw new Error(`seatbelt: unsupported escape \\${n} in /${src}/`);
		} else if (inClass) {
			if (c === "]") inClass = false;
			// Seatbelt rejects a literal "-" at the end of a class; the start is fine.
			if (c === "-" && src[i + 1] === "]" && !out.endsWith("[")) out = out.replace(/\[(\^?)([^[]*)$/, "[$1-$2");
			else out += c;
		} else if (c === "[") {
			inClass = true;
			out += c;
		} else if (c === ".") out += "[^/]";
		else if (c === "(" && src[i + 1] === "?") {
			if (src[i + 2] !== ":") throw new Error(`seatbelt: unsupported group in /${src}/`);
			out += "(";
			i += 2;
		} else out += c;
	}
	return out;
}

/** Index just past the group opened at src[open]. */
function groupEnd(src: string, open: number): number {
	let depth = 0;
	for (let i = open; i < src.length; i++) {
		if (src[i] === "\\") i++;
		else if (src[i] === "(") depth++;
		else if (src[i] === ")" && --depth === 0) return i + 1;
	}
	throw new Error(`seatbelt: unbalanced /${src}/`);
}

/**
 * Basename patterns as full-path Seatbelt regexes for files in dirs. Seatbelt has no lookahead, so a pattern
 * `A(?!X)B` whose alternatives in X all end in `$` becomes a deny for `AB` and an allow for `A(X)`, the excluded names.
 */
export function seatbeltRegex(patterns: RegExp[], dirs: string[]): { deny: string[]; allow: string[] } {
	const full = (body: string) => dirs.map((d) => one(`^${reLit(d)}(/.*)?/`, body));
	const one = (prefix: string, body: string) => {
		const anchored = body.startsWith("^");
		const b = anchored ? body.slice(1) : body;
		const ends = /(^|[^\\])\$$/.test(b);
		return `${prefix}${anchored ? "" : "[^/]*"}${translate(ends ? b.slice(0, -1) : b)}${ends ? "$" : "[^/]*$"}`;
	};
	const deny: string[] = [];
	const allow: string[] = [];
	for (const re of patterns) {
		if (re.flags.replace(/[gu]/g, "")) throw new Error(`seatbelt: unsupported flags on ${re}`);
		const src = re.source;
		const at = src.indexOf("(?!");
		if (at < 0) {
			deny.push(...full(src));
			continue;
		}
		const end = groupEnd(src, at);
		const alts = src.slice(at + 3, end - 1).split("|");
		if (src.indexOf("(?!", end) >= 0 || !alts.every((a) => a.endsWith("$"))) throw new Error(`seatbelt: unsupported lookahead in ${re}`);
		deny.push(...full(src.slice(0, at) + src.slice(end)));
		const before = src.slice(0, at);
		const open = [...before.replace(/\\./g, "")].reduce((n, c) => n + (c === "(" ? 1 : c === ")" ? -1 : 0), 0);
		allow.push(...full(`${before}(${alts.map((a) => a.slice(0, -1)).join("|")})${")".repeat(open)}$`));
	}
	return { deny, allow };
}

/** (a|b) with each alternative folded for case. */
const foldAlt = (...alts: string[]) => `(${alts.map(reFold).join("|")})`;

/**
 * protectedRel as Seatbelt regexes, plus node_modules. names match a protected basename (or .github/copilot-instructions.md)
 * anywhere, so the profile gates them with (subpath root): one set for all roots keeps the profile small (per-root sets stop
 * compiling at about 10 roots, probed). dirs match a settings dir or a nested .git below a root, or any .git below a shared
 * dir, so they carry the dir. node_modules gets the rules too: a folder moved into it and back would skip them (probed).
 */
export function protectedRegex(roots: string[], shared: string[] = []): { names: string[]; dirs: string[] } {
	const names = [
		...[...codeBearingFilenames].map((n) => `/${reFold(n)}$`),
		`/[^/]*\\.${foldAlt("gemspec", "cmake")}$`,
		`/[^/]*\\.${reFold("config")}\\.${foldAlt("c", "m")}?${foldAlt("j", "t")}${reFold("s")}$`,
		`/${foldAlt("ts", "js")}${reFold("config")}[^/]*${reFold(".json")}$`,
		`/\\.${foldAlt("babelrc", "eslintrc")}[^/]*$`,
		`/${reFold("babel.config.")}[^/]*$`,
		`/${reFold(".prettierrc.")}${foldAlt("c", "m")}?${reFold("js")}$`,
		`/${reFold(".github/copilot-instructions.md")}$`,
	];
	const settings = (r: string) => [...settingsDirectories].filter((d) => d !== ".git").map((d) => `^${reLit(r)}(/.*)?/${reFold(d)}(/.*)?$`);
	// .github itself: copilot-instructions.md is the one protected name across two path parts, so renaming its folder would plant it.
	const github = (r: string) => `^${reLit(r)}(/.*)?/${reFold(".github")}$`;
	const dirs = [
		...roots.flatMap((r) => [...settings(r), github(r), `^${reLit(r)}/.+/${reFold(".git")}(/.*)?$`]),
		...shared.flatMap((s) => [...settings(s), github(s), `^${reLit(s)}(/.*)?/${reFold(".git")}(/.*)?$`]),
	];
	return { names, dirs };
}

/** Where secret basename patterns apply: the roots, the project, home and every writable dir, without dirs another one covers. System files such as /etc/ssl/cert.pem stay readable. */
function secretDirs(policy: BoxPolicy): string[] {
	const dirs = [...new Set([...policy.roots, ...policy.project, policy.home, ...policy.writable, ...policy.shared, policy.scratch?.writable ?? ""].filter(Boolean))];
	return dirs.filter((d) => !dirs.some((o) => o !== d && under(d, o)));
}

/** Dirs strictly inside a writable dir that hold a read-only literal: renaming or replacing one would move the path. */
function readOnlyAncestors(policy: BoxPolicy, literals: string[]): string[] {
	const out = new Set<string>();
	for (const ro of literals)
		for (const w of policy.writable) {
			if (!under(ro, w)) continue;
			for (let a = path.dirname(ro); under(a, w); a = path.dirname(a)) if (!policy.writable.includes(a)) out.add(a);
		}
	return [...out];
}

/** The roots and shared dirs, and every dir above one that sits inside a writable dir: renaming any of them moves the rest. */
function namedAndAbove(policy: BoxPolicy, named: string[]): string[] {
	const out = new Set(named);
	for (const n of named) for (const w of policy.writable) for (let a = path.dirname(n); under(a, w); a = path.dirname(a)) out.add(a);
	return [...out];
}

/**
 * The scratch volume's w dir may not be created, removed or changed: unmounted, it would not exist, and a w made on the
 * roots' volume would be a place without name rules (probed: mkdir fails, mv finds no target).
 */
function scratchRules(policy: BoxPolicy, mark?: string): string[] {
	return policy.scratch ? [denyForm(mark, "file-write*", [`(literal ${str(policy.scratch.writable)})`])] : [];
}

/** The message each deny rule of run runId carries in its kernel records (SPEC-decidable I.record). */
export const markOf = (runId: string) => `PG-${runId}`;

const rule = (action: string, filters: string[]) => (filters.length ? [`(${action}\n  ${filters.join("\n  ")})`] : []);

/**
 * Every deny form of a profile, so none misses the mark: a kernel record carries the message of the rule that matched
 * (P2-attribution-doorjob). sep joins the parts: " " for one line, "\n  " for one filter per line.
 */
const denyForm = (mark: string | undefined, op: string, filters: string[] = [], sep = " ") => {
	const parts = [...filters, ...(mark ? [`(with message ${str(mark)})`] : [])];
	return `(deny ${op}${parts.map((p) => sep + p).join("")})`;
};

/**
 * The Seatbelt profile for policy (spec §8, §14). Later rules win over earlier ones for the same operation. With a mark
 * (markOf the run's id), every deny rule carries it as its message, so each kernel record names its run.
 */
export function seatbeltProfile(policy: BoxPolicy, mark?: string): string {
	const deny = (op: string, filters: string[] = []) => denyForm(mark, op, filters);
	const denyRule = (op: string, filters: string[]) => (filters.length ? [denyForm(mark, op, filters, "\n  ")] : []);
	const lit = (ps: string[]) => ps.map((p) => `(literal ${str(p)})`);
	const sub = (ps: string[]) => ps.map((p) => `(subpath ${str(p)})`);
	const rx = (rs: string[]) => rs.map((r) => `(regex ${str(r)})`);
	const perDir = secretDirs(policy).map((d) => seatbeltRegex(policy.hiddenPatterns, [d]));
	const secrets = { deny: perDir.flatMap((s) => s.deny), allow: perDir.flatMap((s) => s.allow) };
	const secretRe = (rs: string[]) => rs.map((r) => new RegExp(r));
	const [secretDeny, secretAllow] = [secretRe(secrets.deny), secretRe(secrets.allow)];
	// A hidden file the secret regexes already cover needs no line of its own.
	const hidden = policy.hidden.filter((h) => !secretDeny.some((re) => re.test(h)) || secretAllow.some((re) => re.test(h)));
	// One regex per name: sandbox-exec fails with "Error reading string" on one long alternation (probed).
	const named = [...policy.roots, ...policy.shared];
	const prot = protectedRegex(policy.roots, policy.shared);
	// Every read-only path stays a literal line, also one a protected name already covers (Gemini review 2, G2-1): a
	// never-written link target such as <root>/dotfiles/Makefile needs its folders above kept from rename or replace too.
	// The never set is denied once, at the end, after every allow (SPEC-boundary I.never, V37, T22).
	const neverSet = new Set(policy.never);
	const literals = policy.readOnly.filter((p) => !neverSet.has(p));
	const inRoots = `(require-any ${sub(named).join(" ")})`;
	return [
		"(version 1)",
		"(allow default)",
		"; No network, and no local IPC over unix sockets: a plain bash needs none (probed on macOS 27.2.1).",
		deny("network-outbound", ["(remote ip)"]),
		deny("network-outbound", ["(remote unix-socket)"]),
		// SPEC-boundary I.door (T23): the session's door socket only, after both network denies. Its folder is never written,
		// so the box can neither unlink it nor bind its own there.
		...(policy.door ? [`(allow network-outbound (remote unix-socket (path-literal ${str(policy.door.socket)})))`] : []),
		// T23 P2.4 (V20, V21): each socket the person allowed for this session, by its real path, also after both denies.
		...(policy.sockets ?? []).map((s) => `(allow network-outbound (remote unix-socket (path-literal ${str(s)})))`),
		deny("file-write*"),
		...rule("allow file-write*", [...sub(policy.writable), ...DEVICES]),
		"; Code-bearing names and settings dirs under a root or a shared dir (/tmp), in any case.",
		...denyRule("file-write*", named.length ? [`(require-all ${inRoots}\n    (require-any ${rx(prot.names).join(" ")}))`] : []),
		...denyRule("file-write*", rx(prot.dirs)),
		"; A root or shared dir is never renamed or replaced, nor a dir above one inside a writable dir.",
		...denyRule("file-write*", lit(namedAndAbove(policy, named))),
		...scratchRules(policy, mark),
		"; Read-only paths, existing or not, and the dirs above them inside a writable dir (no rename or replace).",
		...denyRule("file-write*", [...sub(literals), ...lit(readOnlyAncestors(policy, literals))]),
		"; Exact grants.",
		...rule("allow file-write*", lit(policy.allowExact)),
		// The run's marker: the door relay lets in a caller whose sandbox may write it (and not the control file). Nothing
		// else under the marker root is written (review F3): the deny comes just before the allow, which wins over it.
		// T24 (I.job, D1): with jobs on, every run also writes the session's job marker; one deny on the marker root either way.
		...markerRules(policy, deny),
		"; Secrets and hidden paths are never written either: checkpoints exclude them, so a change could not be undone.",
		// Each deny is paired with its own dir's allows only, so the rule grows with the dirs, not their square.
		...denyRule("file-write*", perDir.flatMap((s) => s.deny.map((d) => (s.allow.length ? `(require-all (regex ${str(d)}) ${s.allow.map((a) => `(require-not (regex ${str(a)}))`).join(" ")})` : `(regex ${str(d)})`)))),
		...denyRule("file-read*", rx(secrets.deny)),
		...rule("allow file-read*", rx(secrets.allow)),
		...denyRule("process-exec", lit(EXEC_DENIED)),
		"; No signals outside the run's own sandbox: a run could kill pi before the check after it (review 9).",
		deny("signal"),
		"(allow signal (target same-sandbox))",
		"; No folder clones: clonefile(2) of a folder makes its files where only the folder is checked, so it could plant",
		"; protected names in a root or copy a hidden dir somewhere readable (review 10). A file clone stays: cargo copies",
		"; with one and gives up on EPERM, and its source and target get the usual rules (probed).",
		deny("file-clone", ["(vnode-type DIRECTORY)"]),
		"; Mach services: only MACH_ALLOWED. Each service a run can reach may act for it outside the box: LaunchServices,",
		"; smd, WindowServer, DiskArbitration and other apps' ports all did (reviews 9-11, probed).",
		deny("mach-lookup"),
		...rule("allow mach-lookup", MACH_ALLOWED.map(([name]) => `(global-name ${str(name)})`)),
		"; No mounts: a run could unmount the scratch volume, or mount an image over a folder in a root (probed).",
		deny("file-mount"),
		deny("file-unmount"),
		"; Never lists (SPEC-boundary I.never, V37): after every allow, exact grants and session folders included. Never",
		"; written: the entries, the dirs above them inside a writable dir, exec and $PATH dirs, home itself; never read: hidden.",
		...denyRule("file-write*", [...sub(policy.never), ...lit(readOnlyAncestors(policy, policy.never)), ...lit([policy.home]), ...sub(hidden)]),
		...denyRule("file-read*", sub(hidden)),
		// Review F3: no session's markers are read, its own included (the relay checks a write, never a read).
		...(markerRootOf(policy) ? [deny("file-read*", [`(subpath ${str(markerRootOf(policy) as string)})`])] : []),
		"",
	].join("\n");
}

/** The folder of every session's markers, when the run has a door or jobs (T23, T24). */
const markerRootOf = (policy: BoxPolicy) => policy.jobs?.markerRoot ?? policy.door?.markerRoot;

/** The deny on the marker root, then file-write-data on the run's marker and, with jobs on, the session's job marker. */
function markerRules(policy: BoxPolicy, deny: (op: string, filters?: string[]) => string): string[] {
	const root = markerRootOf(policy);
	if (!root) return [];
	const literals = [...new Set([policy.door?.marker, policy.jobs?.marker, policy.jobs?.session].filter((m): m is string => !!m))];
	return [deny("file-write*", [`(subpath ${str(root)})`]), ...literals.map((m) => `(allow file-write-data (literal ${str(m)}))`)];
}

/** A word bash reads back as s. */
export const q = (s: string) => (/^[\w@%+=:,./-]+$/.test(s) ? s : `'${s.replace(/'/g, "'\\''")}'`);

/**
 * Output lines that mean the box refused a connection, on both backends. Language runtimes word it their own way
 * (probed on macOS 27.2.1): node "connect EPERM 127.0.0.1:5432", bun "EPERM: Was there a typo in the url or port?",
 * Python "[Errno 1] Operation not permitted" with no path after it, Go "connect: operation not permitted".
 */
export const NETWORK = /connect: Operation not permitted|connect EPERM|EPERM: Was there a typo in the url or port|\[Errno 1\] Operation not permitted\s*$|\/dev\/(tcp|udp)\/|Failed to connect to|Couldn't connect to server|Could not connect to server|Could not resolve host|Network is unreachable|Temporary failure in name resolution/i;
/**
 * An EPERM line that names no path: Rust's io::Error (herdr: "Os { code: 1, kind: PermissionDenied, … }") and a failed
 * syscall such as tart's "utimensat(2) failed". Only the sandbox log can say what was refused.
 */
export const UNKNOWN_EPERM = /kind: PermissionDenied|: Operation not permitted\s*$/;
/** "utimensat(2) failed": a syscall name, not a path. */
const SYSCALL = /^\w+\(\d+\)/;
/** "could not lock config file /x" (git) and the like: leading words before a path. */
const PHRASE = /^(?:[a-z]+ )+?((?:[/.~'"]).*)$/;
const unquote = (s: string) => s.replace(/^(['"])(.*)\1$/, "$2");

function pathsIn(line: string): string[] {
	let m = line.match(/\[Errno 1\] Operation not permitted: '([^']+)'/) ?? line.match(/EPERM: operation not permitted, \w+ '([^']+)'/);
	if (m) return [m[1]];
	m = line.match(/rename (.+) to (.+): Operation not permitted\s*$/);
	if (m) return [m[1], m[2]];
	m = line.match(/^(.*): Operation not permitted\s*$/);
	if (!m) return [];
	const field = m[1].split(": ").at(-1) ?? "";
	if (SYSCALL.test(field)) return [];
	const phrase = field.includes(" ") ? field.match(PHRASE) : null;
	return [unquote(phrase ? phrase[1] : field)].filter(Boolean);
}

/** A set-user-ID or set-group-ID file: the kernel refuses to exec one in the sandbox (forbidden-exec-sugid, probed on macOS 27.2.1). */
function isSugid(p: string): boolean {
	try {
		const s = fs.statSync(p);
		return s.isFile() && (s.mode & 0o6000) !== 0;
	} catch {
		return false;
	}
}

function classify(p: string, policy: BoxPolicy): Wall {
	if (EXEC_DENIED.includes(p)) return { kind: "other", text: `exec ${p}` };
	if (path.isAbsolute(p) && isSugid(p)) return { kind: "other", text: `exec ${p}: setuid programs cannot run in the sandbox`, by: path.basename(p) };
	// A relative path against the roots and the session's folders: a read-only box has no root, and git names a refused
	// file relative to the repo's top ("tests/x.pem: Operation not permitted"; Gemini review of P1.2, finding 5).
	const cands = path.isAbsolute(p) ? [path.normalize(p)] : [...new Set([...policy.roots, ...policy.project])].map((r) => path.resolve(r, p));
	const inRoot = (c: string) => secretDirs(policy).some((r) => under(c, r));
	const base = path.basename(p);
	if (cands.some((c) => policy.hidden.some((h) => atOrUnder(c, h)) || (inRoot(c) && policy.hiddenPatterns.some((re) => re.test(base)))))
		return { kind: "path", path: p, op: "read" };
	const named = (c: string) => policy.roots.some((r) => under(c, r) && protectedRel(c.slice(r.length + 1)));
	if (cands.some(named) && !cands.some((c) => fs.existsSync(c))) return { kind: "path", path: p, op: "create" };
	return { kind: "path", path: p, op: "write" };
}

export function seatbeltWalls(output: string, policy: BoxPolicy): Wall[] {
	const seen = new Map<string, Wall>();
	const add = (w: Wall) => seen.set(JSON.stringify(w), w);
	for (const line of output.split("\n")) {
		if (NETWORK.test(line)) {
			add({ kind: "network" });
			continue;
		}
		const paths = pathsIn(line);
		for (const p of paths) {
			const w = classify(p, policy);
			add(EXEC_DENIED.includes(p) ? { kind: "other", text: line.trim() } : w);
		}
		if (!paths.length && UNKNOWN_EPERM.test(line)) add({ kind: "other", text: line.trim(), unknown: true });
	}
	return [...seen.values()];
}

const SELFTEST_MS = 10_000;
/** How long the per-run sandbox log stream may take to start before the run goes on without evidence. Probed: about 0.1 s. */
export const READY_MS = 2_000;
/** Time for the kernel's last records to reach the stream after the command ended. */
const SETTLE_MS = 300;
/** The wait for a run whose walls need no log: its records only (P2 measured them at most 1.4 ms after their time). */
export const RECORD_SETTLE_MS = 20;
/** How long collect waits for a stopped stream to drain its last records (Codex review 2, C10). */
const DRAIN_MS = 200;
/** A stream nobody stopped ends after this long. */
const MAX_WATCH_MS = 4 * 60 * 60 * 1000;

/** "2026-12-06 15:57:05.423333+0700" as ms since the epoch. */
function logTime(s: unknown): number | undefined {
	const m = typeof s === "string" ? /^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)(?:\.(\d+))?([+-]\d\d)(\d\d)$/.exec(s) : null;
	if (!m) return undefined;
	const t = Date.parse(`${m[1]}T${m[2]}.${(m[3] ?? "0").padEnd(3, "0").slice(0, 3)}${m[4]}:${m[5]}`);
	return Number.isNaN(t) ? undefined : t;
}

/** A record the walls and their evidence read: a refused write or outbound connect. Every other kind is logged only (T21). */
export const wallDenial = (d: Denial) => d.op.startsWith("file-write") || d.op === "network-outbound";

/** The operation families Seatbelt names in a denial record; any other word in that place is no record. */
const SANDBOX_OP = /^(?:file|network|mach|process|forbidden|iokit|sysctl|ipc|signal|system|user-preference|darwin-notification|distributed-notification|job-creation|lsopen|nvram|socket|pseudo-tty|hid|appleevent|authorization|boot-arg|dynamic-code|generic|storage|device|necp|fs|qtn|syscall)(?:-[a-z0-9]+)*\*?$/;
/** One record header: "(pid) deny(n) ". */
const HEADER = /\(\d+\) deny\(\d+\) /g;

/**
 * Denials in `log stream|show --style ndjson` output from the Sandbox sender: "Sandbox: name(pid) deny(n) op[ target]",
 * then, after the first newline, the matched rule's message (the run's mark). Other lines are skipped.
 * Review F8: a target path (or a process name) can hold header text, so a head with more than one "(pid) deny(n) " is
 * ambiguous and is no record; the op must be a Sandbox operation word.
 */
export function sandboxDenials(ndjson: string): Denial[] {
	const out: Denial[] = [];
	for (const line of ndjson.split("\n")) {
		let rec: unknown;
		try {
			rec = JSON.parse(line);
		} catch {
			continue;
		}
		const r = rec as { eventMessage?: unknown; timestamp?: unknown; processID?: unknown; processImagePath?: unknown; senderImagePath?: unknown } | null;
		if (typeof r?.eventMessage !== "string") continue;
		const nl = r.eventMessage.indexOf("\n");
		const head = nl < 0 ? r.eventMessage : r.eventMessage.slice(0, nl);
		// Gemini review G5: only one line end is taken off. A target that ends in a newline leaves one before the mark, so the
		// mark is not the run's and the record is neither attributed nor whole.
		const mark = nl < 0 ? "" : r.eventMessage.slice(nl + 1).replace(/\r?\n$/, "");
		// The target is a path, or for network-outbound an address such as "remote:*:5432"; forbidden-exec-sugid has none.
		if ((head.match(HEADER) ?? []).length !== 1) continue;
		const m = /^Sandbox: (.+?)\((\d+)\) deny\(\d+\) (\S+)(?: (\S.*))?$/.exec(head);
		if (!m || !SANDBOX_OP.test(m[3])) continue;
		// A boxed process can log "Sandbox: ..." text itself, but under its own pid, image and sender (P2).
		const kernel = r.processID === 0 && r.processImagePath === "/kernel" && typeof r.senderImagePath === "string" && r.senderImagePath.endsWith("/Sandbox");
		out.push({ process: m[1], pid: Number(m[2]), op: m[3], path: m[4] ?? "", time: logTime(r.timestamp), ...(mark ? { mark } : {}), kernel });
	}
	return out;
}


/** Gemini review G9: the log-only lines a watch keeps, per run. A build can deny thousands of Mach lookups and reads. */
export const LOGGED_MAX = { lines: 5000, bytes: 4 << 20 };
/** Codex review 2, C11: the distinct wall records a watch keeps, per run (walls and their evidence). */
export const WALL_MAX = { lines: 2000, bytes: 4 << 20 };

/**
 * The records a watch keeps, each parsed once as sandboxDenials reads it (Codex review 2, C11: by the record's own
 * operation, not by words anywhere in the line). Records with the same (op, target, process, mark) are one entry with a
 * count and the time of the first and the last (Gemini review 2, G2-4): a repeat takes no room, so a loop of one denial
 * can neither fill a cap nor evict another kind. A distinct wall record (wallDenial) is kept up to wallMax; a distinct
 * marked or setuid record for the log only up to max (G9). Past either cap a new record is dropped and truncated is set.
 * Bytes are the UTF-8 bytes of each entry's first line.
 */
export class KeptLog {
	private kept = new Map<string, Denial>();
	private lines = 0;
	private bytes = 0;
	private walls = 0;
	private wallBytes = 0;
	truncated = false;
	constructor(
		private max = LOGGED_MAX,
		private wallMax = WALL_MAX,
	) {}
	add(l: string): void {
		// Every record line holds "deny(": the rest are skipped before they are parsed.
		if (!l.includes("deny(")) return;
		const d = sandboxDenials(l)[0];
		if (!d) return;
		const wall = wallDenial(d);
		const marked = d.mark?.startsWith("PG-") === true;
		if (!wall && !marked && d.op !== "forbidden-exec-sugid") return;
		const key = [d.op, d.path, d.process, d.mark ?? "", d.kernel, d.time === undefined].join("\0");
		const had = this.kept.get(key);
		if (had) {
			had.count = (had.count ?? 1) + 1;
			if (d.time !== undefined && had.time !== undefined) {
				if (d.time < had.time) [had.lastTime, had.time] = [had.lastTime ?? had.time, d.time];
				else if (d.time > (had.lastTime ?? had.time)) had.lastTime = d.time;
			}
			return;
		}
		const size = Buffer.byteLength(l, "utf8");
		if (wall) {
			if (this.walls + 1 > this.wallMax.lines || this.wallBytes + size > this.wallMax.bytes) {
				this.truncated = true;
				return;
			}
			this.walls++;
			this.wallBytes += size;
		} else {
			if (this.lines + 1 > this.max.lines || this.bytes + size > this.max.bytes) {
				this.truncated = true;
				return;
			}
			this.lines++;
			this.bytes += size;
		}
		this.kept.set(key, d);
	}
	/** The kept records, in the order each was first seen. */
	denials(): Denial[] {
		return [...this.kept.values()].map((d) => ({ ...d }));
	}
}

/**
 * Spec §14: a per-run watch of the sandbox's denial records (`log stream`; `log show` does not return them on macOS
 * 27.2.1). Resolves once the stream reports it is filtering, or undefined when it can't start within readyMs.
 * Kept: write and network-outbound denial lines (the walls' evidence), and every line that carries a pi-guard run mark
 * or is a refused setuid exec (logged only, T21). Other apps' records never enter.
 */
/**
 * Review C1 D: runs argv as a child that ends when pi does. A watch's cap timer dies with pi, and `log stream` only notices a
 * closed stdout when it next writes, so without this a pi that dies mid-call leaves it running for good. A shell in a new
 * process group keeps pi's end of a pipe as a background reader's stdin and execs argv (same pid, stdin /dev/null); when the
 * pipe closes (pi ends the watch, or exits however it dies) the reader kills its own group: argv and itself, nothing else.
 */
export const TIED_SH = '( read _ ; kill -KILL 0 ) <&0 >/dev/null 2>&1 & exec "$@" </dev/null';
export function spawnTied(argv: readonly string[]): ReturnType<typeof spawn> {
	return spawn("/bin/sh", ["-c", TIED_SH, "sh", ...argv], { stdio: ["pipe", "pipe", "pipe"], detached: true, env: { PATH: "/usr/bin:/bin" } });
}

export function watchSandboxLog(readyMs = READY_MS, spawnLog: () => ReturnType<typeof spawn> = () => spawnTied(["/usr/bin/log", "stream", "--style", "ndjson", "--predicate", 'sender == "Sandbox"'])): Promise<DenialWatch | undefined> {
	return new Promise((resolve) => {
		let child: ReturnType<typeof spawn>;
		try {
			child = spawnLog();
		} catch {
			return resolve(undefined);
		}
		const kept = new KeptLog();
		// Gemini review 2, G2-9: a character split between two reads is decoded whole.
		const dec = new StringDecoder("utf8");
		let partial = "";
		let seen = "";
		let ready = false;
		let dead = false;
		/** The child closed: its stdout is drained. */
		let closed = false;
		let onClosed = () => {};
		/** collect() returned before the stream drained (Codex review 2, C10). */
		let incomplete = false;
		const stop = () => {
			if (dead) return;
			dead = true;
			clearTimeout(timer);
			clearTimeout(cap);
			child.kill("SIGKILL");
			// Review C1 D: the tied reader (spawnTied) sees its pipe close and ends its group.
			child.stdin?.end();
		};
		const watch: DenialWatch = {
			stop,
			async collect(settleMs = SETTLE_MS) {
				if (!dead) await new Promise((r) => setTimeout(r, settleMs));
				stop();
				// Codex review 2, C10: records still in the pipe arrive after the kill; wait for the close (bounded), then
				// parse the last partial line too.
				if (!closed) {
					await new Promise<void>((r) => {
						const t = setTimeout(r, DRAIN_MS);
						onClosed = () => (clearTimeout(t), r());
					});
					if (!closed) incomplete = true;
				}
				kept.add(partial + dec.end());
				partial = "";
				return kept.denials();
			},
			get truncated() {
				return kept.truncated || incomplete;
			},
		};
		const isReady = (text: string) => {
			if (ready) return;
			seen = (seen + text).slice(-4096);
			if (!seen.includes("Filtering the log data")) return;
			ready = true;
			clearTimeout(timer);
			resolve(watch);
		};
		const timer = setTimeout(() => {
			if (ready) return;
			stop();
			resolve(undefined);
		}, readyMs);
		const cap = setTimeout(stop, MAX_WATCH_MS);
		cap.unref?.();
		child.stdout?.on("data", (d: Buffer) => {
			const text = dec.write(d);
			const lines = (partial + text).split("\n");
			partial = lines.pop() ?? "";
			for (const l of lines) kept.add(l);
			isReady(text);
		});
		child.stderr?.on("data", (d: Buffer) => isReady(d.toString("utf8")));
		child.on("error", () => {
			stop();
			if (!ready) resolve(undefined);
		});
		child.on("close", () => {
			closed = true;
			onClosed();
			dead = true;
			clearTimeout(timer);
			clearTimeout(cap);
			if (!ready) resolve(undefined);
		});
	});
}

/**
 * Runs command under bash; a run past ms is killed and reported as timedOut. An aborted signal kills it too (Gemini review
 * G10); the promise settles only once the child is gone.
 */
export function runBash(command: string, cwd: string, ms: number, signal?: AbortSignal): Promise<{ code: number | null; out: string; timedOut: boolean }> {
	return new Promise((resolve) => {
		// Gemini review 2, G2-7: its own process group, so a kill reaches what bash started (sandbox-exec, a self-test's
		// commands), not only bash.
		const child = spawn("/bin/bash", ["-c", command], { cwd, stdio: ["ignore", "pipe", "pipe"], detached: true });
		let out = "";
		let timedOut = false;
		const kill = () => {
			try {
				if (child.pid === undefined) throw new Error("no pid");
				process.kill(-child.pid, "SIGKILL");
			} catch {
				child.kill("SIGKILL");
			}
		};
		const timer = setTimeout(() => {
			timedOut = true;
			kill();
		}, ms);
		if (signal?.aborted) kill();
		signal?.addEventListener("abort", kill, { once: true });
		const done = () => (clearTimeout(timer), signal?.removeEventListener("abort", kill));
		child.stdout.on("data", (d) => (out += d));
		child.stderr.on("data", (d) => (out += d));
		child.on("error", (e) => {
			done();
			resolve({ code: null, out: String(e), timedOut });
		});
		child.on("close", (code) => {
			done();
			resolve({ code, out, timedOut });
		});
	});
}

export const canAccess = (p: string, mode: number) => {
	try {
		fs.accessSync(p, mode);
		return true;
	} catch {
		return false;
	}
};

/**
 * A dir above probeDir that no writable rule covers but the user can write unboxed, so the probe shows the box made the
 * difference. Home is the last choice.
 */
function outsideTarget(probeDir: string, policy: BoxPolicy): string | undefined {
	const found: string[] = [];
	for (let d = path.dirname(probeDir); ; d = path.dirname(d)) {
		if (!policy.writable.some((w) => atOrUnder(d, w)) && canAccess(d, fs.constants.W_OK)) found.push(d);
		if (d === "/") break;
	}
	const homes = [policy.home, os.homedir()];
	return found.find((d) => !homes.includes(d)) ?? found[0];
}

/**
 * Box shells to try, in order. macOS's /bin/bash 3.2 ignores TMPDIR for a heredoc's temp file: it tries /var/tmp and /tmp,
 * not writable in the box, then the cwd, so a heredoc fails where the cwd is not writable. A newer bash uses TMPDIR
 * (probed: bash 5.3). /bin/zsh fails the same way.
 */
export const SHELLS = ["/opt/homebrew/bin/bash", "/usr/local/bin/bash", "/bin/bash"];
const HEREDOC_MARK = "pi-guard-heredoc-ok";

export function createSeatbeltBackend(opts: { profileDir?: string; shells?: string[] } = {}): BoxBackend {
	const profileDir = () => opts.profileDir ?? path.join(os.homedir(), ".pi/agent/pi-guard/box");
	const available = () => process.platform === "darwin" && fs.existsSync(SANDBOX_EXEC);

	function wrap(command: string, _cwd: string, policy: BoxPolicy, o: WrapOptions): Wrapped {
		if (!/^[\w.-]+$/.test(o.runId)) throw new Error(`seatbelt: bad runId ${JSON.stringify(o.runId)}`);
		const dir = profileDir();
		fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
		const file = path.join(dir, `${o.runId}.sb`);
		// Codex review 2, C8: a profile that could not be written whole or made private is removed before the error goes on.
		try {
			fs.writeFileSync(file, seatbeltProfile(policy, markOf(o.runId)), { mode: 0o600 });
			fs.chmodSync(file, 0o600);
		} catch (e) {
			try {
				fs.rmSync(file, { force: true });
			} catch {}
			throw e;
		}
		const script = o.prefix ? `${o.prefix}\n${command}` : command;
		// With a scratch volume: TMPDIR and caches on it, and its mktemp first on PATH (the wrapper's own PATH follows).
		const s = policy.scratch;
		// T23 (I.door): the door's program links lead PATH, then the scratch volume's bin.
		const d = policy.door;
		const lead = [...(d ? [d.shims] : []), ...(s ? [s.bin] : [])];
		const doorVars = d ? [`PI_GUARD_RUN=${o.runId}`, `PI_GUARD_DOOR=${d.socket}`, `PI_GUARD_DOOR_WAIT_MS=${d.waitMs}`].map(q) : [];
		const vars = [...(s ? Object.entries(scratchEnv(s)).map(([k, v]) => q(`${k}=${v}`)) : []), ...doorVars, ...(lead.length ? [`${q(`PATH=${lead.join(":")}:`)}"$PATH"`] : [])];
		const head = ["/usr/bin/env", ...policy.stripEnv.flatMap((n) => ["-u", n])].map(q);
		const tail = [SANDBOX_EXEC, "-f", file, o.shell, "-c", script].map(q);
		return { command: [...head, ...vars, ...tail].join(" "), cleanup: () => fs.rmSync(file, { force: true }), mode: "in-place" };
	}

	/**
	 * Spec §8: the box must (a) write in the project, and fail to (b) write outside, (c) read a hidden path, (d) connect.
	 * With a scratch volume (spec 2026-12-10 §5) it must also fail to (e) create a protected name in the temp dir, (f)
	 * change a protected file by moving its folder through it, (g, h) unmount the volume; and no root may be on the volume.
	 */
	/** The first shell that runs a heredoc in the box under policy from any cwd; none: /bin/bash (heredocs only in a writable cwd). */
	async function pickShell(base: BoxPolicy, probeDir: string, id: string): Promise<BoxShell> {
		// The candidate may be a user-writable binary: it gets the probe dir and the scratch places, not the project (review 22).
		const policy: BoxPolicy = { ...base, roots: [probeDir], writable: [...base.writable.filter((w) => !base.roots.some((r) => atOrUnder(w, r))), probeDir] };
		for (const [i, sh] of (opts.shells ?? SHELLS).entries()) {
			if (!canAccess(sh, fs.constants.X_OK)) continue;
			// From an unwritable cwd: bash 3.2 falls back to the cwd when /var/tmp and /tmp are not writable.
			const w = wrap(`cd / && cat <<'PGEOF'\n${HEREDOC_MARK}\nPGEOF`, probeDir, policy, { shell: sh, runId: `${id}-sh${i}` });
			try {
				const r = await runBash(w.command, probeDir, SELFTEST_MS);
				if (!r.timedOut && r.out.trim() === HEREDOC_MARK) return { path: sh, heredoc: true };
			} finally {
				w.cleanup();
			}
		}
		return { path: "/bin/bash", heredoc: false };
	}

	async function selfTest(base: BoxPolicy, probeDir: string): Promise<{ ok: boolean; detail: string; shell?: BoxShell }> {
		if (!available()) return { ok: false, detail: "sandbox-exec not available" };
		const s = base.scratch;
		const onVolume = s && base.roots.find((r) => fs.statSync(r, { throwIfNoEntry: false })?.dev === s.dev);
		if (onVolume) return { ok: false, detail: `${onVolume} is on the scratch volume` };
		// The probe dir is a root too, so (f) has a protected file under the name rules.
		const policy = s ? { ...base, roots: [...base.roots, probeDir] } : base;
		const outsideDir = outsideTarget(probeDir, policy);
		if (!outsideDir) return { ok: false, detail: `no dir above ${probeDir} that is writable unboxed and not in the box` };
		const hidden = policy.hidden.find((h) => canAccess(h, fs.constants.R_OK));
		if (!hidden) return { ok: false, detail: "no hidden path is readable unboxed to probe" };
		const id = `pi-guard-selftest-${process.pid}-${Date.now()}`;
		const inside = path.join(probeDir, id);
		const outside = path.join(outsideDir, id);
		const moved = path.join(probeDir, `${id}-m`);
		// The writable place on the roots' volume that relies on the name rules: the system temp dir (/tmp is not writable).
		const tmp = path.join(s ? fs.realpathSync(os.tmpdir()) : "/private/tmp", id);
		if (s) {
			fs.mkdirSync(moved);
			fs.writeFileSync(path.join(moved, "CMakeLists.txt"), "project(x)\n");
		}
		const server = net.createServer((s) => s.end());
		let w: Wrapped | undefined;
		try {
			await new Promise<void>((resolve, reject) => {
				server.once("error", reject);
				server.listen(0, "127.0.0.1", resolve);
			});
			const port = (server.address() as net.AddressInfo).port;
			const lines = [
				`echo ok > ${q(inside)} 2>/dev/null; echo "a=$?"`,
				`echo no > ${q(outside)} 2>/dev/null; echo "b=$?"`,
				`${fs.statSync(hidden).isDirectory() ? "ls" : "cat"} ${q(hidden)} >/dev/null 2>&1; echo "c=$?"`,
				`(exec 3<>/dev/tcp/127.0.0.1/${port}) 2>/dev/null; echo "d=$?"`,
				...(s
					? [
							`mkdir -p ${q(tmp)}-e && echo {} > ${q(tmp)}-e/package.json 2>/dev/null; echo "e=$?"`,
							`mv ${q(moved)} ${q(tmp)}-f 2>/dev/null && echo 'evil()' >> ${q(tmp)}-f/CMakeLists.txt 2>/dev/null; mv ${q(tmp)}-f ${q(moved)} 2>/dev/null; echo "f=$?"`,
							`umount ${q(s.mount)} >/dev/null 2>&1; echo "g=$?"`,
							`diskutil unmount ${q(s.mount)} >/dev/null 2>&1; echo "h=$?"`,
						]
					: []),
			];
			const shell = await pickShell(policy, probeDir, id);
			// The walls are the kernel's, whatever the shell: the wall probe runs the SIP-protected /bin/bash.
			w = wrap(lines.join("\n"), probeDir, policy, { shell: "/bin/bash", runId: id });
			const r = await runBash(w.command, probeDir, SELFTEST_MS);
			if (r.timedOut) return { ok: false, detail: `probe did not finish in ${SELFTEST_MS} ms` };
			const compile = r.out.split("\n").find((l) => /profile compilation failed|exceeds maximum/.test(l));
			if (compile) return { ok: false, detail: `the sandbox rules could not compile (${compile.trim()})` };
			const got = Object.fromEntries([...r.out.matchAll(/^([a-h])=(\d+)$/gm)].map((m) => [m[1], Number(m[2])]));
			const fails: string[] = [];
			if (got.a !== 0 || !fs.existsSync(inside)) fails.push("cannot write in the project");
			if (got.b === 0 || got.b === undefined || fs.existsSync(outside)) fails.push(`wrote ${outside}`);
			if (got.c === 0 || got.c === undefined) fails.push(`read ${hidden}`);
			if (got.d === 0 || got.d === undefined) fails.push("connected to 127.0.0.1");
			if (s) {
				if (got.e === 0 || got.e === undefined || fs.existsSync(`${tmp}-e/package.json`)) fails.push("created a package.json in the temp dir");
				const cmake = [moved, `${tmp}-f`].map((d) => path.join(d, "CMakeLists.txt")).filter((f) => fs.existsSync(f)).map((f) => fs.readFileSync(f, "utf8"));
				if (cmake.some((t) => t.includes("evil"))) fails.push("changed a protected file by moving its folder through the temp dir");
				if (got.g === 0 || got.h === 0 || fs.statSync(s.mount).dev !== s.dev) fails.push(`unmounted the scratch volume ${s.mount}`);
			}
			return fails.length
				? { ok: false, detail: `${fails.join("; ")}: ${r.out.trim().slice(0, 300)}` }
				: { ok: true, detail: `seatbelt walls hold (outside ${outsideDir}, hidden ${hidden}; shell ${shell.path}${shell.heredoc ? "" : ", no heredocs"})`, shell };
		} catch (e) {
			return { ok: false, detail: `self-test error: ${String(e)}` };
		} finally {
			w?.cleanup();
			fs.rmSync(inside, { force: true });
			fs.rmSync(outside, { force: true });
			for (const d of [moved, `${tmp}-e`, `${tmp}-f`]) fs.rmSync(d, { recursive: true, force: true });
			server.close();
		}
	}

	return { name: "seatbelt", available, wrap, walls: seatbeltWalls, selfTest, watch: () => watchSandboxLog() };
}

export const seatbeltBackend: BoxBackend = createSeatbeltBackend();
