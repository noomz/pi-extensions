/**
 * Parse a bash command into simple commands with sh-syntax (mvdan/sh, WASM).
 *
 * Soundness rule: anything the walker cannot resolve statically makes the
 * result `ok: false` (UNKNOWN), or marks a command `dynamic`. Neither ever
 * matches an allow rule or enters the classifier envelope.
 */
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parse as shParse } from "sh-syntax/sync";

/** Placeholder for an argument whose value is not known statically. */
export const DYN = "\u0000dyn";

export interface Redirect {
	op: string;
	/** Resolved absolute path, `&N` for fd duplication, or null when unknown (heredoc, dynamic). */
	target: string | null;
	/** Heredoc text, only when the delimiter is quoted (no expansion) and the body is literal. */
	body?: string;
}

export interface SimpleCommand {
	/** Basename of argv[0], e.g. "pnpm" for "/usr/bin/pnpm". */
	program: string;
	/** argv[0] as the shell sees it after expansion, e.g. "./git" or "/usr/bin/git". */
	argv0: string;
	/** argv[1..], with DYN for unresolved words. */
	args: string[];
	/** Working directory when this command runs; null when unknown. */
	cwd: string | null;
	redirects: Redirect[];
	/** Some argument or redirect target is unresolved. */
	dynamic: boolean;
	/** Wrappers stripped to reach this command (sudo, env, xargs, find). */
	via: string[];
	/** Environment assignments prefixed to the command (`LC_ALL=C sort`). */
	assigns: string[];
	/** Values an earlier statement in the call set (`X=1`, `export X=1`), which may reach this command's environment. */
	envSet: string[];
	/** Stdin comes from a pipe. */
	piped?: boolean;
}

export interface ParseResult {
	/** False means UNKNOWN: some construct was not statically resolvable. */
	ok: boolean;
	commands: SimpleCommand[];
	unknown: string[];
	/** Programs whose output is fed to a shell/interpreter as code (curl in `curl x | sh`). */
	shellFeeders: string[];
	/** Some job runs in the background (`x &`) and may still run after the call, which a trailing bare `wait` rules out. */
	detached: boolean;
}

export const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "csh", "tcsh"]);
/** Shells whose `-c` script is read as nested commands (POSIX syntax). */
const NESTED_SHELLS = new Set(["sh", "bash", "dash"]);
const INTERPRETERS = new Set([...SHELLS, "python", "python3", "node", "perl", "ruby", "php", "deno", "bun", "osascript"]);
const DANGEROUS_ENV = new Set(["PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "BASH_ENV", "ENV", "PROMPT_COMMAND", "IFS", "DYLD_INSERT_LIBRARIES"]);
const REDIR_OPS: Record<number, string> = {
	63: ">", 64: ">>", 65: "<", 66: "<>", 67: "<&", 68: ">&", 69: ">|", 70: ">>|",
	71: "<<", 72: "<<-", 73: "<<<", 74: "&>", 75: "&>|", 76: "&>>", 77: "&>>|",
};
const WRAPPER_VALUE_FLAGS: Record<string, Set<string>> = {
	sudo: new Set(["-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U"]),
	doas: new Set(["-u", "-C"]),
	env: new Set(["-u", "-C", "-S"]),
	nice: new Set(["-n"]),
	timeout: new Set(["-s", "-k", "--signal", "--kill-after"]),
	stdbuf: new Set(["-i", "-o", "-e"]),
	ionice: new Set(["-c", "-n", "-p"]),
	xargs: new Set(["-I", "-n", "-P", "-d", "-L", "-s", "-E", "-a"]),
};
const PLAIN_WRAPPERS = new Set(["time", "nohup", "command", "builtin", "exec", "nice", "timeout", "stdbuf", "ionice"]);

/** `command -v name` and `command -V name` only look names up. `command name` and `command -p name` run them. */
export function commandLookup(args: readonly (string | null)[]): boolean {
	const opts: string[] = [];
	for (const a of args) {
		if (a === null || !a.startsWith("-")) break;
		opts.push(a);
	}
	return opts.length > 0 && opts.every((o) => /^-[pvV]+$/.test(o)) && opts.some((o) => /[vV]/.test(o));
}

export function expandHome(p: string, home: string): string | null {
	if (p === "~") return home;
	if (p.startsWith("~/")) return home + p.slice(1);
	if (p.startsWith("~")) return null; // ~user
	return p;
}

/** Resolve p against cwd. Null when p is dynamic or relative to an unknown cwd. */
export function resolveIn(cwd: string | null, p: string, home: string): string | null {
	if (p.includes(DYN)) return null;
	const e = expandHome(p, home);
	if (e === null) return null;
	if (e.startsWith("/")) return path.posix.normalize(e);
	if (cwd === null) return null;
	return path.posix.normalize(path.posix.join(cwd, e));
}

/** The file pi's read, edit and write tools open for a path argument, as pi's resolveToCwd reads it. Null for a file URL pi rejects or a path resolveIn cannot place. */
export function resolveToolPath(raw: string, cwd: string, home: string): string | null {
	const p = raw.replace(/[\u00A0\u2000-\u200A\u202F\u205F\u3000]/g, " ").replace(/^@/, "");
	// pi expands only `~` and `~/`; `~user/x` is a name under cwd.
	if (/^~[^/]/.test(p)) return resolveIn(cwd, `./${p}`, home);
	if (!p.startsWith("file://")) return resolveIn(cwd, p, home);
	try {
		return resolveIn(cwd, fileURLToPath(p), home);
	} catch {
		return null;
	}
}

interface State {
	cwd: string | null;
	/** `set -e` is on: a failed cd ends the script, so later commands keep its cwd. */
	errexit?: boolean;
}
// biome-ignore lint: AST nodes are loosely typed here on purpose.
type Node = any;

class Walker {
	commands: SimpleCommand[] = [];
	unknown: string[] = [];
	feeders: string[] = [];
	backgrounds = 0;
	/** A function named wait, `enable` or `alias` may make a trailing `wait` return before the jobs end. */
	waitShadowed = false;
	private substProgs: string[] = [];
	/** Variables an earlier statement set or exported. Later commands may see them in their environment. */
	private envSet: string[] = [];

	constructor(private home: string) {}

	stmts(list: Node[], st: State): void {
		list.forEach((s, i) => {
			const before = st.cwd;
			this.stmt(s, st);
			// `cd x; next` or `cd x <newline> next`: if cd failed, next runs in the old dir.
			if (i < list.length - 1 && st.cwd !== before && !st.errexit) st.cwd = null;
		});
	}

	stmt(s: Node, st: State): void {
		if (s?.background) this.backgrounds++;
		const cmd = s?.cmd;
		if (!cmd) return;
		const redirs: Redirect[] = (s.redirs ?? []).map((r: Node) => this.redir(r, st));
		switch (cmd.type) {
			case "CallExpr":
				this.call(cmd, redirs, st);
				return;
			case "BinaryCmd":
				if (redirs.length) this.unknown.push("redirect on compound command");
				this.binary(cmd, st);
				return;
			case "Subshell":
				if (redirs.some(isWriteRedirect)) this.unknown.push("redirect on subshell");
				this.stmts(cmd.stmts ?? [], { cwd: st.cwd });
				return;
			case "Block":
				if (redirs.some(isWriteRedirect)) this.unknown.push("redirect on block");
				this.stmts(cmd.stmts ?? [], st);
				return;
			case "TimeClause":
				if (cmd.stmt) this.stmt(cmd.stmt, st);
				return;
			case "DeclClause":
				this.deepSubst(cmd, st);
				for (const a of cmd.args ?? []) {
					// `export FOO` and `declare -a arr` give no value, so the environment keeps what it had.
					if (!a.name?.value || a.naked) continue;
					const parts: Node[] = a.value?.parts ?? [];
					const literal = !a.array && parts.every((p) => p.type === "Lit" || p.type === "SglQuoted");
					this.envSet.push(`${a.name.value}=${literal ? parts.map((p) => p.value).join("") : DYN}`);
				}
				return;
			case "TestClause":
			case "ArithmCmd":
			case "LetClause":
				// No command of their own; still walk any substitutions inside.
				this.deepSubst(cmd, st);
				return;
			default:
				if (cmd.type === "FuncDecl" && cmd.name?.value === "wait") this.waitShadowed = true;
				this.unknown.push(`unsupported construct ${cmd.type}`);
				// Still surface nested commands so hard-deny sees them; their cwd is unknown.
				this.deepStmts(cmd, { cwd: null });
				return;
		}
	}

	binary(cmd: Node, st: State): void {
		const op = cmd.op;
		if (op === 11) {
			// &&: y runs only if x succeeded, so x's cwd change holds.
			this.stmt(cmd.x, st);
			this.stmt(cmd.y, st);
		} else if (op === 12) {
			// ||: y runs when x failed; a cd in either side leaves the cwd ambiguous.
			const a = { cwd: st.cwd };
			this.stmt(cmd.x, a);
			const b = { cwd: a.cwd === st.cwd ? st.cwd : null };
			const b0 = b.cwd;
			this.stmt(cmd.y, b);
			if (a.cwd !== st.cwd || b.cwd !== b0) st.cwd = null;
		} else if (op === 13 || op === 14) {
			// Pipe: each side runs in its own subshell.
			const leftStart = this.commands.length;
			this.stmt(cmd.x, { cwd: st.cwd });
			const rightStart = this.commands.length;
			this.stmt(cmd.y, { cwd: st.cwd });
			for (const c of this.commands.slice(rightStart)) c.piped = true;
			const right = this.commands[rightStart];
			if (right && readsScriptFromStdin(right)) {
				this.unknown.push(`pipe into ${right.program}`);
				for (const c of this.commands.slice(leftStart, rightStart)) this.feeders.push(c.program);
			}
		} else {
			this.unknown.push(`binary operator ${op}`);
		}
	}

	call(cmd: Node, redirs: Redirect[], st: State): void {
		const assigns: string[] = [];
		for (const a of cmd.assigns ?? []) {
			const name = a.name?.value ?? "";
			if (DANGEROUS_ENV.has(name)) this.unknown.push(`assignment to ${name}`);
			if (a.array) this.unknown.push("array assignment");
			const v = a.value ? this.word(a.value, st) : "";
			assigns.push(`${name}=${v ?? DYN}`);
		}
		const args: Node[] = cmd.args ?? [];
		if (args.length === 0) {
			// A bare `X=1` changes an already exported X, or any X under set -a, for later commands.
			this.envSet.push(...assigns);
			return;
		}
		this.substProgs = [];
		const words = args.map((w) => this.word(w, st));
		const subst = this.substProgs;
		this.simple(words, redirs, st, [], false, assigns, subst);
	}

	simple(
		words: (string | null)[],
		redirs: Redirect[],
		st: State,
		via: string[],
		dynamicIn: boolean,
		assigns: string[],
		subst: string[],
	): void {
		if (words.length === 0) return;
		const first = words[0];
		if (first === null) {
			this.unknown.push("dynamic program name");
			return;
		}
		const program = path.posix.basename(first);
		const rest = words.slice(1);

		// Wrappers: strip and analyse the wrapped command.
		if (program === "sudo" || program === "doas" || program === "env" || (PLAIN_WRAPPERS.has(program) && !(program === "command" && commandLookup(rest))) || program === "xargs") {
			const valueFlags = WRAPPER_VALUE_FLAGS[program] ?? new Set<string>();
			let i = 0;
			while (i < rest.length) {
				const w = rest[i];
				if (w === null) break;
				if (program === "env" && /^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) {
					if (DANGEROUS_ENV.has(w.split("=")[0])) this.unknown.push(`env ${w.split("=")[0]}`);
					assigns.push(w);
					i++;
					continue;
				}
				if (w.startsWith("-")) {
					if (program === "sudo" && /^-[^-]*b|^--background$/.test(w)) this.backgrounds++;
					i += valueFlags.has(w) ? 2 : 1;
					continue;
				}
				if (program === "timeout" && /^[0-9.]+[smhd]?$/.test(w)) {
					i++;
					break;
				}
				if (program === "nice" && /^-?[0-9]+$/.test(w)) {
					i++;
					continue;
				}
				break;
			}
			const inner = rest.slice(i);
			if (inner.length > 0) {
				this.simple(inner, redirs, st, [...via, program], dynamicIn || program === "xargs", assigns, subst);
				return;
			}
			// Bare wrapper (e.g. `env`, `xargs` -> echo): record it as is.
		}

		// `bash -c '<fixed script>'`: read the script as nested commands that inherit this call's
		// cwd, wrappers, env and redirects (so `> build.log` still counts as a write).
		if (NESTED_SHELLS.has(program) && !dynamicIn) {
			const flag = rest[0];
			const script = rest[1];
			if (flag && /^-[ex]*c[ex]*$/.test(flag) && typeof script === "string" && rest.slice(2).every((w) => w !== null)) {
				let file: Node;
				try {
					file = shParse(script);
				} catch (e) {
					this.unknown.push(`${program} -c: parse error: ${String(e).slice(0, 80)}`);
					return;
				}
				const start = this.commands.length;
				this.stmts(file.stmts ?? [], { cwd: st.cwd });
				for (const c of this.commands.slice(start)) {
					c.via = [...via, ...c.via];
					c.assigns = [...assigns, ...c.assigns];
					c.redirects = [...c.redirects, ...redirs];
					if (redirs.some((r) => r.target === null && isWriteRedirect(r))) c.dynamic = true;
				}
				return;
			}
		}

		if (program === "eval" || program === "source" || program === ".") {
			this.unknown.push(program);
		}
		if (SHELLS.has(program)) {
			if (rest.some((w) => w !== null && /^-[a-zA-Z]*c[a-zA-Z]*$/.test(w))) this.unknown.push(`${program} -c`);
			if (rest.some((w) => w === null)) this.unknown.push(`${program} with dynamic script`);
			if (subst.length) this.feeders.push(...subst);
		}

		const cmd: SimpleCommand = {
			program,
			argv0: first,
			args: rest.map((w) => w ?? DYN),
			cwd: st.cwd,
			redirects: redirs,
			dynamic: dynamicIn || rest.some((w) => w === null) || redirs.some((r) => r.target === null && isWriteRedirect(r)),
			via,
			assigns,
			envSet: [...this.envSet],
		};
		this.commands.push(cmd);
		if (program === "printf") this.printfVar(rest);

		if (readsScriptFromStdin(cmd)) {
			if (redirs.some((r) => r.op.startsWith("<"))) this.unknown.push(`heredoc or stdin into ${program}`);
			else this.unknown.push(`${program} reading script from stdin`);
		}

		if (program === "find") {
			const ix = rest.findIndex((w) => w === "-exec" || w === "-execdir" || w === "-ok" || w === "-okdir");
			if (ix >= 0) {
				let end = rest.findIndex((w, j) => j > ix && (w === ";" || w === "+"));
				if (end < 0) end = rest.length;
				this.simple(rest.slice(ix + 1, end), [], st, [...via, "find"], true, [], []);
			}
		}

		if (program === "set" && rest.some((w, j) => (w !== null && /^-[a-zA-Z]*e/.test(w)) || (w === "-o" && rest[j + 1] === "errexit"))) st.errexit = true;

		if (program === "cd" || program === "pushd") {
			const target = rest.find((w) => w === null || !w.startsWith("-"));
			if (rest.length === 0) st.cwd = this.home;
			else if (target === undefined || target === null || target === "-") st.cwd = null;
			else st.cwd = resolveIn(st.cwd, target, this.home);
		} else if (program === "popd") {
			st.cwd = null;
		}
	}

	/** `printf -v NAME` assigns NAME in this shell, like a bare `NAME=...`. */
	private printfVar(rest: (string | null)[]): void {
		const opt = rest[0];
		if (!opt?.startsWith("-v")) return;
		const name = opt === "-v" ? rest[1] : opt.slice(2);
		if (!name || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
			this.unknown.push("printf -v with an unchecked name");
			return;
		}
		if (DANGEROUS_ENV.has(name)) this.unknown.push(`assignment to ${name}`);
		this.envSet.push(`${name}=${DYN}`);
	}

	/** Static value of a word, or null if it depends on runtime state. */
	word(w: Node, st: State): string | null {
		let out = "";
		let dyn = false;
		const parts: Node[] = w?.parts ?? [];
		parts.forEach((p, i) => {
			const v = this.part(p, st, i === 0, false);
			if (v === null) dyn = true;
			else out += v;
		});
		return dyn ? null : out;
	}

	part(p: Node, st: State, first: boolean, quoted: boolean): string | null {
		switch (p.type) {
			case "Lit": {
				let v: string = p.value;
				if (!quoted) {
					if (first && v.startsWith("~")) {
						const slash = v.indexOf("/");
						const head = slash < 0 ? v : v.slice(0, slash);
						const e = expandHome(head, this.home);
						if (e === null) return null;
						v = e + (slash < 0 ? "" : v.slice(slash));
					}
					v = v.replace(/\\(.)/gs, "$1");
				} else {
					v = v.replace(/\\([$`"\\\n])/g, "$1");
				}
				return v;
			}
			case "SglQuoted":
				return p.value;
			case "DblQuoted": {
				let out = "";
				for (const q of p.parts ?? []) {
					const v = this.part(q, st, false, true);
					if (v === null) return null;
					out += v;
				}
				return out;
			}
			case "ParamExp": {
				const simple = !p.exp && !p.slice && !p.repl && !p.length && !p.excl && !p.index && !p.nestedParam;
				const name = p.param?.value;
				if (simple && name === "HOME") return this.home;
				if (simple && name === "PWD") return st.cwd;
				return null;
			}
			case "CmdSubst":
			case "ProcSubst": {
				// `wait` does not wait for a process substitution.
				if (p.type === "ProcSubst") this.backgrounds++;
				// A nested call replaces substProgs, so keep the outer list and add to it, or only the last substitution counts.
				const outer = this.substProgs;
				const start = this.commands.length;
				this.stmts(p.stmts ?? [], { cwd: st.cwd });
				this.substProgs = outer;
				for (const c of this.commands.slice(start)) outer.push(c.program);
				return null;
			}
			default:
				return null;
		}
	}

	redir(r: Node, st: State): Redirect {
		const op = REDIR_OPS[r.op] ?? `op${r.op}`;
		if (op === "<<" || op === "<<-") {
			if (r.hdoc) this.deepSubst(r.hdoc, st);
			const quoted = (r.word?.parts ?? []).some((p: Node) => p.type === "SglQuoted" || p.type === "DblQuoted");
			const parts: Node[] = r.hdoc?.parts ?? [];
			if (!quoted || !parts.every((p) => p.type === "Lit")) return { op, target: null };
			return { op, target: null, body: parts.map((p) => p.value as string).join("") };
		}
		const v = r.word ? this.word(r.word, st) : null;
		if (op === "<<<") return { op, target: null };
		if (v === null) return { op, target: null };
		if ((op === ">&" || op === "<&") && /^([0-9]+|-)$/.test(v)) return { op, target: `&${v}` };
		return { op, target: resolveIn(st.cwd, v, this.home) };
	}

	/** Walk substitutions nested anywhere under node. */
	deepSubst(node: Node, st: State): void {
		if (!node || typeof node !== "object") return;
		if (Array.isArray(node)) {
			for (const n of node) this.deepSubst(n, st);
			return;
		}
		if (node.type === "CmdSubst" || node.type === "ProcSubst") {
			this.part(node, st, false, false);
			return;
		}
		for (const [k, v] of Object.entries(node)) if (k !== "type") this.deepSubst(v, st);
	}

	/** Walk every statement nested under node (for unsupported constructs). */
	deepStmts(node: Node, st: State): void {
		if (!node || typeof node !== "object") return;
		if (Array.isArray(node)) {
			for (const n of node) this.deepStmts(n, st);
			return;
		}
		if (node.type === "Stmt") {
			this.stmt(node, st);
			return;
		}
		for (const [k, v] of Object.entries(node)) if (k !== "type") this.deepStmts(v, st);
	}
}

export function isWriteRedirect(r: Redirect): boolean {
	return r.op.startsWith(">") || r.op.startsWith("&>") || r.op === "<>";
}

/** An interpreter invoked with no script argument reads its program from stdin. */
export function readsScriptFromStdin(c: SimpleCommand): boolean {
	if (!INTERPRETERS.has(c.program) && !/^python[0-9.]*$/.test(c.program)) return false;
	const positional = c.args.filter((a) => !a.startsWith("-") || a === "-");
	if (positional.length === 0) {
		// `python -c x`, `node -e x`, `bash -c x`: code is an argument, not stdin.
		return !c.args.some((a) => /^-[a-zA-Z]*[ce]$/.test(a) || a === "--eval" || a === "-p" || a === "--version" || a === "-V" || a === "--help");
	}
	return positional[0] === "-" || c.args.includes("-s");
}

/** Parse a bash command line. Never throws: parser errors give UNKNOWN. */
export function parseCommand(text: string, cwd: string, home: string): ParseResult {
	let file: Node;
	try {
		file = shParse(text);
	} catch (e) {
		return { ok: false, commands: [], unknown: [`parse error: ${String(e).slice(0, 120)}`], shellFeeders: [], detached: false };
	}
	const w = new Walker(home);
	w.stmts(file.stmts ?? [], { cwd });
	// A bare `wait` as the last statement waits for jobs started at the top level, not those of a subshell or block.
	const stmts: Node[] = file.stmts ?? [];
	const last = stmts.at(-1);
	const shadowed = w.waitShadowed || w.commands.some((c) => c.program === "enable" || c.program === "alias");
	const waits = !shadowed && !last?.background && last?.cmd?.type === "CallExpr" && last.cmd.args?.length === 1 && last.cmd.args[0].parts?.length === 1 && last.cmd.args[0].parts[0].value === "wait";
	const detached = w.backgrounds > 0 && !(waits && w.backgrounds === stmts.filter((s) => s.background).length);
	return { ok: w.unknown.length === 0, commands: w.commands, unknown: w.unknown, shellFeeders: w.feeders, detached };
}

/** Short display form, e.g. `pnpm test --filter web @/repo`. */
export function showCommand(c: SimpleCommand): string {
	const args = c.args.map((a) => (a === DYN ? "<dynamic>" : /\s/.test(a) ? JSON.stringify(a) : a));
	const via = c.via.length ? `${c.via.join(" ")} ` : "";
	return `${via}${[c.program, ...args].join(" ")}`;
}
