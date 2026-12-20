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
import { type Env, PROGRAM_DIRS } from "./effects.ts";

/** Placeholder for an argument whose value is not known statically. */
export const DYN = "\u0000dyn";

/** A tart VM name as `tart ip NAME` takes it. */
export const TART_VM = /^[A-Za-z0-9_][\w.-]*$/;
/** Marks the address of a tart VM inside a word (`admin@\x00tart:NAME\x00:/tmp`). The NUL cannot occur in a typed command. */
export const TART_MARK = /\x00tart:([A-Za-z0-9_][\w.-]*)\x00/;

export interface Redirect {
	op: string;
	/** Explicit file descriptor to the left of the operator. */
	fd?: string;
	/** Resolved absolute path, `&N` for fd duplication, or null when unknown (heredoc, dynamic). */
	target: string | null;
	/** The target word as written, before cwd and `..` are resolved. */
	word?: string;
	/** Working directory in which this redirect is opened (when known); preserved across block/subshell `cd`. */
	cwd?: string | null;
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
	/** A copy of the command before it, for a further directory the call may run it in. */
	alt?: true;
	/** This command stands for multiple possible iterations of a loop. */
	mayRepeat?: true;
	redirects: Redirect[];
	/** Some argument or redirect target is unresolved. */
	dynamic: boolean;
	/** Dynamic because of where it runs, not its own words: an earlier statement may have changed HOME (so a resolved ~ may be stale), or xargs feeds it. */
	dynamicContext?: true;
	/** Wrappers stripped to reach this command (sudo, env, xargs, find). */
	via: string[];
	/** Environment assignments prefixed to the command (`LC_ALL=C sort`). */
	assigns: string[];
	/** Values an earlier statement in the call set (`X=1`, `export X=1`), which may reach this command's environment. */
	envSet: string[];
	/** Words consumed by stripped wrappers, with DYN for unresolved ones. */
	wrapperArgs?: string[];
	/** Stdin comes from a pipe. */
	piped?: boolean;
	/** Shared identifier for commands running concurrently inside the same pipeline. */
	pipeId?: number;
	/** Command runs inside a background (`&`) statement. */
	background?: boolean;
	/** Top-level background join epoch (incremented after each unconditional top-level bare `wait` when all background jobs are top-level and `wait` is unshadowed). */
	bgEpoch?: number;
	/**
	 * For ssh, scp and rsync: words of args (by index) that are `user@` plus the address of a tart VM, written
	 * `$(tart ip NAME)` or as a variable whose only assignment is that. The word carries TART_MARK where the address stood.
	 * The word in args stays DYN, so every other reader sees an unknown value.
	 */
	tart?: Record<number, string>;
	/**
	 * Every unresolved word, prefix and redirect only stands for text: a plain `$name` or a `$(...)` whose commands are
	 * walked, never arithmetic, a parameter operator or indirection. For printf, test and `[`, no unresolved word can
	 * be read as `-v` with a name after it.
	 */
	textOnly?: boolean;
}

/** Group the mutually exclusive cwd copies of each command in execution order. */
export function commandGroups<T extends Pick<SimpleCommand, "alt">>(commands: T[]): T[][] {
	const groups: T[][] = [];
	for (const c of commands) {
		if (c.alt && groups.length) groups[groups.length - 1].push(c);
		else groups.push([c]);
	}
	return groups;
}

export interface ParseResult {
	/** False means UNKNOWN: some construct was not statically resolvable. */
	ok: boolean;
	budgetExhausted: boolean;
	commands: SimpleCommand[];
	unknown: string[];
	/** Programs whose output is fed to a shell/interpreter as code (curl in `curl x | sh`). */
	shellFeeders: string[];
	/** Some job runs in the background (`x &`) and may still run after the call, which a trailing bare `wait` rules out. */
	detached: boolean;
	/** Any command in the call runs asynchronously in the background (`&`, `sudo -b`, or process substitution), even if a trailing `wait` joins it. */
	hasBackground?: boolean;
	/** True when a standard nested shell (`sh`, `bash`, `dash`) expanded a `-c` script. */
	inlineShell?: boolean;
}

export const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "csh", "tcsh"]);
/** Shells whose `-c` script is read as nested commands (POSIX syntax). */
const NESTED_SHELLS = new Set(["sh", "bash", "dash"]);
export const INTERPRETERS = new Set([...SHELLS, "python", "python3", "node", "perl", "ruby", "php", "deno", "bun", "osascript"]);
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
export const PLAIN_WRAPPERS = new Set(["time", "nohup", "command", "builtin", "exec", "nice", "timeout", "stdbuf", "ionice"]);
/** Names a function may not take: builtins and programs the walker reads specially, whose meaning a body would change. */
const GUARDED_NAMES = new Set([
	...INTERPRETERS, ...PLAIN_WRAPPERS, "sudo", "doas", "env", "xargs", ":", ".", "source", "eval", "cd", "pushd", "popd",
	"set", "shopt", "printf", "echo", "find", "wait", "enable", "alias", "unalias", "unset", "export", "declare", "typeset",
	"local", "readonly", "read", "mapfile", "readarray", "getopts", "let", "trap", "test", "[", "true", "false", "pwd",
	"type", "hash", "break", "continue", "return", "exit", "kill", "umask", "ulimit",
]);
/** Builtins that can declare a nameref, whose plain `$r` reads a subscript and so runs code. */
const DECLARERS = new Set(["declare", "typeset", "local"]);
/** Builtins that only steer control flow. */
const CONTROL = new Set(["break", "continue", "return"]);
/** Variables a loop may not bind, since the walker reads them itself. */
const WALKER_VARS = new Set(["HOME", "PWD", "OLDPWD", "CDPATH"]);
const MAX_LOOP_ITEMS = 16;
/** Statements one parse may walk; nested literal loops multiply. */
const WALK_BUDGET = 20_000;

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
	try {
		const name = p.startsWith("file://") ? fileURLToPath(p) : /^~[^/]/.test(p) ? `./${p}` : p;
		const resolved = resolveIn(cwd, name, home);
		return resolved === null ? null : path.posix.resolve(resolved);
	} catch {
		return null;
	}
}

/** Every directory the shell may be in, sorted; null when any of them is unknown. */
type Cwd = readonly string[] | null;
/** More directories than this count as unknown, so chained relative cds stay small. */
const MAX_CWDS = 8;

function union(...cs: Cwd[]): Cwd {
	const out = new Set<string>();
	for (const c of cs) {
		if (c === null) return null;
		for (const d of c) out.add(d);
	}
	return out.size > MAX_CWDS ? null : [...out].sort();
}

/** p resolved in each directory; a set holding an unknown result is unknown. */
function resolveAll(cwd: Cwd, p: string, home: string): Cwd {
	if (cwd === null) {
		const r = resolveIn(null, p, home);
		return r === null ? null : [r];
	}
	const rs = cwd.map((d) => resolveIn(d, p, home));
	return rs.every((r) => r !== null) ? union(rs) : null;
}

const single = (cwd: Cwd): string | null => (cwd?.length === 1 ? cwd[0] : null);

interface State {
	/** Where the shell may be when the walked statements went on: each succeeded, or failed where errexit would not end the script. */
	cwd: Cwd;
	/** Where the shell may be after the last statement failed in a way errexit would end the script. */
	hard?: Cwd;
	/** errexit applies here: a failed cd ends the script, so later commands keep its cwd. Set once per call by callErrexit. */
	errexit?: boolean;
}
// biome-ignore lint: AST nodes are loosely typed here on purpose.
type Node = any;

class Walker {
	commands: SimpleCommand[] = [];
	unknown: string[] = [];
	feeders: string[] = [];
	backgrounds = 0;
	inlineShell = false;
	private nextPipeId = 1;
	private bgEpoch = 0;
	/** A function named wait, `enable` or `alias` may make a trailing `wait` return before the jobs end. */
	waitShadowed = false;
	private substProgs: string[] = [];
	/** Variables an earlier statement set or exported. Later commands may see them in their environment. */
	private envSet: string[] = [];
	/** Loop variables bound to one item while the body is walked; null for an item whose words are not known. */
	private vars = new Map<string, string | null>();
	/** Functions declared at the top level, by name. A plain call walks the body instead of a program. */
	private funcs = new Map<string, Node>();
	/** Every body declared, kept after a redefinition, so hard-deny sees each one even if no call reached it. */
	private bodies = new Map<Node, string>();
	private called = new Set<Node>();
	private calling = new Set<string>();
	/** Variables whose one assignment in the call is `NAME=$(tart ip VM)`, run before any use; the value is the VM. */
	private tartVars = new Map<string, string>();
	/** Statements that run unconditionally in the main shell, so an assignment in them is set for later ones. */
	private topStmts = new Set<Node>();
	root: Node[] = [];
	/** Count of cd, pushd and popd walked so far. A change inside a loop or branch makes its cwd uncertain. */
	private cds = 0;
	private depth = 0;
	private budget = WALK_BUDGET;
	get budgetExhausted(): boolean {
		return this.budget < 0;
	}

	/** Every statement walked so far is on the allowlist in plainStmt, so none could have set CDPATH or HOME. */
	private plain = true;
	/** Count of `~` and `$HOME` words expanded after a statement off that allowlist, when HOME may hold anything. */
	private homeShifts = 0;

	/** CDPATH may be set, so a relative cd target can land in another tree. */
	constructor(
		private home: string,
		private cdpath: boolean,
	) {}

	/** The call's statements; finds the ones that run first and unconditionally. */
	setRoot(stmts: Node[]): void {
		this.root = stmts;
		for (const s of stmts) {
			if (s.background) continue;
			for (let n = s; n; n = n.cmd?.type === "BinaryCmd" && (n.cmd.op === 11 || n.cmd.op === 12) ? n.cmd.x : undefined) this.topStmts.add(n);
		}
	}

	stmts(list: Node[], st: State): void {
		list.forEach((s, i) => {
			this.stmt(s, st);
			// `cd x; next` or `cd x <newline> next`: if cd failed, next runs in the old dir.
			if (i < list.length - 1 && !st.errexit) st.cwd = union(st.cwd, st.hard ?? null);
		});
	}

	stmt(s: Node, st: State): void {
		if (--this.budget < 0) {
			if (this.budget === -1) this.unknown.push("script too long to walk");
			return;
		}
		this.depth++;
		const cds = this.cds;
		st.hard = undefined;
		const bgStart = s?.background ? this.commands.length : -1;
		try {
			this.stmtCmd(s, st);
		} finally {
			this.depth--;
			if (bgStart >= 0) {
				for (const c of this.commands.slice(bgStart)) c.background = true;
			}
			if (this.topStmts.has(s) && isBareWaitStmt(s)) {
				this.bgEpoch++;
			}
		}
		// A compound that ran a cd may fail anywhere inside it.
		st.hard ??= this.cds === cds ? st.cwd : null;
	}

	private stmtCmd(s: Node, st: State): void {
		if (s?.negated) {
			// set -e does not apply under `!`.
			const n: State = { cwd: st.cwd };
			const cds = this.cds;
			this.stmtCmd({ ...s, negated: false }, n);
			// A failed cd under `!` does not end the script either, so the shell goes on from either dir.
			st.cwd = union(n.cwd, n.hard ?? (this.cds === cds ? n.cwd : null));
			st.hard = st.cwd;
			return;
		}
		if (s?.background) {
			this.backgrounds++;
			// A background job runs in a subshell, so its cd never moves this shell.
			st.hard = st.cwd;
			st = { cwd: st.cwd };
		}
		const cmd = s?.cmd;
		if (!cmd) {
			// A statement that is only redirects (`> file`) opens the file all the same (review 28).
			if ((s?.redirs ?? []).map((r: Node) => this.redir(r, st)).some(opensFile)) this.unknown.push("redirect with no command");
			return;
		}
		if (!plainStmt(s)) this.plain = false;
		const shifts = this.homeShifts;
		const redirs: Redirect[] = (s.redirs ?? []).map((r: Node) => {
			const redirect = this.redir(r, st);
			if (r.n) redirect.fd = r.n.value;
			return redirect;
		});
		const outerCwd = single(st.cwd);
		switch (cmd.type) {
			case "CallExpr":
				if (this.topStmts.has(s) && !s.negated) this.noteTartAssign(cmd);
				this.call(cmd, redirs, st, (s.redirs ?? []).every((r: Node) => (!r.word || textWord(r.word)) && (!r.hdoc || textWord(r.hdoc))), shifts);
				return;
			case "BinaryCmd":
				if (redirs.length) this.unknown.push("redirect on compound command");
				this.binary(cmd, st);
				return;
			case "Subshell":
				this.wrapped(redirs, outerCwd, () => this.subshell(() => this.stmts(cmd.stmts ?? [], { cwd: st.cwd })));
				st.hard = st.cwd;
				return;
			case "Block":
				this.wrapped(redirs, outerCwd, () => this.stmts(cmd.stmts ?? [], st));
				return;
			case "TimeClause":
				this.wrapped(redirs, outerCwd, () => cmd.stmt && this.stmt(cmd.stmt, st));
				return;
			case "IfClause":
			case "ForClause":
			case "WhileClause":
			case "CaseClause": {
				const start = this.commands.length;
				if (cmd.type === "IfClause") this.ifClause(cmd, st);
				else if (cmd.type === "ForClause") this.forClause(cmd, st);
				else if (cmd.type === "WhileClause") this.repeat(st, (b) => this.stmts(cmd.do ?? [], { ...b, cwd: this.cond(cmd.cond, b) }));
				else this.caseClause(cmd, st);
				this.wrapSince(start, [], [], redirs, [], outerCwd);
				return;
			}
			case "FuncDecl":
				this.declare(cmd, s, redirs);
				return;
			case "DeclClause": {
				if (redirs.some(opensFile)) this.unknown.push("redirect with no command");
				st.hard = st.cwd;
				this.deepSubst(cmd, st);
				if (this.exportsFunction(cmd)) this.unknown.push("function exported to child shells");
				const operands: (string | null)[] = (cmd.args ?? []).filter((a: Node) => a.naked && !a.name?.value).map((a: Node) => literalText(a.value));
				const nameref = cmd.variant?.value !== "export" && namerefFlags(operands);
				if (nameref) this.unknown.push("nameref");
				this.declOperands(operands);
				const exports = cmd.variant?.value === "export" || operands.some((o) => o !== null && /^-[^-]*x/.test(o));
				for (const a of cmd.args ?? []) {
					if (a.index) this.arith(numericArith(a.index));
					if (a.array) this.unknown.push("array assignment");
					if (a.naked && !a.name?.value) {
						// `export "A=b"` assigns too.
						const v = literalText(a.value);
						if (v !== null && v.includes("=") && !/^[-+]/.test(v)) this.envSet.push(v);
						continue;
					}
					if (!a.name?.value) continue;
					// `export FOO` exports a value the walker may not know. `declare -a arr` gives no value.
					if (a.naked) {
						if (exports) this.envSet.push(`${a.name.value}=${DYN}`);
						continue;
					}
					const parts: Node[] = a.value?.parts ?? [];
					const literal = !nameref && parts.every((p) => p.type === "Lit" || p.type === "SglQuoted");
					this.envSet.push(`${a.name.value}=${literal ? parts.map((p) => p.value).join("") : DYN}`);
				}
				return;
			}
			case "TestClause":
			case "ArithmCmd":
			case "LetClause":
				// No command of their own; still walk any substitutions inside.
				if (redirs.some(opensFile)) this.unknown.push("redirect with no command");
				st.hard = st.cwd;
				this.deepSubst(cmd, st);
				this.arith(cmd.type === "TestClause" ? testArith(cmd.x) : numericArith(cmd.x ?? cmd.exprs));
				return;
			default:
				this.unknown.push(`unsupported construct ${cmd.type}`);
				// Still surface nested commands so hard-deny sees them; their cwd is unknown.
				this.deepStmts(cmd, { cwd: null });
				return;
		}
	}

	/** A subshell cannot set CDPATH or HOME for the statements after it. */
	private subshell(walk: () => void): void {
		const plain = this.plain;
		walk();
		this.plain = plain;
	}

	/** A word's value, or null when it expanded `~` or `$HOME` after HOME may have changed. */
	private unshifted(word: () => string | null): string | null {
		const shifts = this.homeShifts;
		const v = word();
		return this.homeShifts === shifts ? v : null;
	}

	/** Bash reads a name in arithmetic as an expression of its own, and a subscript there can run code. */
	private arith(known: boolean): void {
		if (!known) this.unknown.push("arithmetic on a name or subscript");
	}

	/** Walk a condition list, where set -e does not apply. Returns the cwd the list ends in. */
	private cond(list: Node[] | undefined, st: State): Cwd {
		const c: State = { cwd: st.cwd };
		this.stmts(list ?? [], c);
		return c.cwd;
	}

	/** A body that runs zero or more times. A cd inside it moves later rounds, so it is walked again from an unknown cwd. */
	private repeat(st: State, body: (b: State) => void, mayRepeat = true): void {
		const cds = this.cds;
		const start = this.commands.length;
		body({ ...st });
		if (this.cds !== cds) {
			body({ ...st, cwd: null });
			st.cwd = null;
		}
		if (mayRepeat) this.markRepeated(start);
	}

	private markRepeated(start: number): void {
		for (let i = start; i < this.commands.length; i++) this.commands[i].mayRepeat = true;
	}

	private ifClause(cmd: Node, st: State): void {
		const cds = this.cds;
		const then: State = { ...st, cwd: this.cond(cmd.cond, st) };
		const other: State = { ...st, cwd: this.cds === cds ? st.cwd : null };
		this.stmts(cmd.then ?? [], then);
		const e = cmd.else;
		if (e?.cond?.length) this.ifClause(e, other);
		else if (e) this.stmts(e.then ?? [], other);
		st.cwd = union(then.cwd, other.cwd);
	}

	private caseClause(cmd: Node, st: State): void {
		this.deepSubst(cmd.word, st);
		const items: Node[] = cmd.items ?? [];
		this.deepSubst(items.map((i) => i.patterns), st);
		const cds = this.cds;
		const walk = (cwd: Cwd) => {
			for (const i of items) this.stmts(i.stmts ?? [], { ...st, cwd });
		};
		walk(st.cwd);
		if (this.cds === cds) return;
		// `;&` and `;;&` run the next branch from where this one left off.
		if (items.some((i) => i.op !== 35)) walk(null);
		st.cwd = null;
	}

	private forClause(cmd: Node, st: State): void {
		const loop = cmd.loop;
		const body: Node[] = cmd.do ?? [];
		if (cmd.select || loop?.type !== "WordIter") {
			if (cmd.select) this.unknown.push("select loop");
			this.deepSubst(loop, st);
			this.arith(numericArith(loop));
			this.repeat(st, (b) => this.stmts(body, b));
			return;
		}
		const name: string = loop.name?.value ?? "";
		if (DANGEROUS_ENV.has(name) || WALKER_VARS.has(name)) this.unknown.push(`loop variable ${name}`);
		const words: Node[] = loop.items ?? [];
		const items = words.map(w => ({
			value: this.unshifted(() => this.word(w, st)),
			mayRepeat: !oneField(w),
		}));
		// Bind only when nothing in the body can reassign the variable. Without `in`, the loop runs over "$@".
		if (items.length === 0 || items.length > MAX_LOOP_ITEMS || this.funcs.size > 0 || mentions(body, name)) {
			this.envSet.push(`${name}=${DYN}`);
			this.repeat(st, (b) => this.stmts(body, b), items.length !== 1 || items[0].mayRepeat);
			return;
		}
		const start = st.cwd;
		const cds = this.cds;
		const walkItem = (cwd: Cwd, mayRepeat: boolean) => {
			const firstCommand = this.commands.length;
			this.stmts(body, { ...st, cwd });
			if (mayRepeat) this.markRepeated(firstCommand);
		};
		for (const { value: v, mayRepeat } of items) {
			this.envSet.push(`${name}=${v ?? DYN}`);
			this.vars.set(name, v === null ? null : loopValue(v));
			walkItem(this.cds === cds ? start : null, mayRepeat);
		}
		// A glob or substitution item runs several rounds, each from where the last one left off.
		if (this.cds !== cds) {
			this.vars.set(name, null);
			walkItem(null, items.some(item => item.mayRepeat));
			st.cwd = null;
		}
		this.vars.delete(name);
	}

	private declare(cmd: Node, s: Node, redirs: Redirect[]): void {
		const name: string = cmd.name?.value ?? "";
		if (name === "wait") this.waitShadowed = true;
		if (GUARDED_NAMES.has(name)) this.unknown.push(`function shadows ${name}`);
		else if (this.depth > 1 || s.background || redirs.length) this.unknown.push(`function ${name} declared inside another command`);
		this.funcs.set(name, cmd.body);
		this.bodies.set(cmd.body, name);
	}

	/** `export -f`, `declare -fx`: a child shell would run the function where the walker sees the program. */
	private exportsFunction(cmd: Node): boolean {
		const flags = (cmd.args ?? [])
			.filter((a: Node) => a.naked && !a.name)
			.map((a: Node) => (a.value?.parts ?? []).map((p: Node) => p.value ?? "").join(""))
			.join("");
		return flags.includes("f") && (cmd.variant?.value === "export" || flags.includes("x"));
	}

	/** A plain call of a declared function runs its body in this shell, with the call's prefix and redirects. */
	private callFunction(name: string, body: Node, redirs: Redirect[], assigns: string[], st: State): void {
		if (this.calling.has(name)) {
			this.unknown.push(`recursive function ${name}`);
			return;
		}
		this.called.add(body);
		this.calling.add(name);
		const start = this.commands.length;
		const cds = this.cds;
		const outerCwd = single(st.cwd);
		this.stmt(body, st);
		this.calling.delete(name);
		// A `return` after a cd may leave the shell anywhere.
		if (this.cds !== cds) st.cwd = st.hard = null;
		this.wrapSince(start, [], assigns, redirs, [], outerCwd);
	}

	/** Bodies of declared functions no plain call reached, so hard-deny still sees them (`trap f EXIT`, `eval f`). */
	uncalledBodies(): void {
		for (const [body, name] of this.bodies) if (!this.called.has(body)) this.callFunction(name, body, [], [], { cwd: null });
	}

	/** Commands walked inside walk run under the redirects of the block, subshell or time around them. */
	private wrapped(redirs: Redirect[], outerCwd: string | null, walk: () => void): void {
		const start = this.commands.length;
		walk();
		this.wrapSince(start, [], [], redirs, [], outerCwd);
	}

	/** Commands walked since start run under the outer wrappers, prefix and redirects. */
	private wrapSince(start: number, via: string[], assigns: string[], redirs: Redirect[], wrapped: string[] = [], outerCwd?: string | null): void {
		const inner = this.commands.slice(start);
		if (inner.length === 0 && redirs.some(opensFile)) this.unknown.push("redirect with no command");
		for (const c of inner) {
			c.via = [...via, ...c.via];
			c.assigns = [...assigns, ...c.assigns];
			if (wrapped.length) c.wrapperArgs = [...wrapped, ...(c.wrapperArgs ?? [])];
			const inherited =
				outerCwd !== undefined
					? redirs.map((r) => (r.cwd === undefined && r.word !== undefined && outerCwd !== c.cwd ? { ...r, cwd: outerCwd } : r))
					: redirs;
			c.redirects = [...inherited, ...c.redirects];
			if (redirs.some((r) => r.target === null && isWriteRedirect(r))) c.dynamic = true;
		}
	}

	binary(cmd: Node, st: State): void {
		const op = cmd.op;
		if (op === 11) {
			// &&: y runs only if x succeeded, so x's cwd change holds. set -e does not apply to x.
			const x: State = { cwd: st.cwd };
			this.stmt(cmd.x, x);
			st.cwd = x.cwd;
			this.stmt(cmd.y, st);
			// If x failed, y was skipped and the script went on from wherever x left it.
			st.cwd = union(st.cwd, x.cwd, x.hard ?? null);
		} else if (op === 12) {
			// ||: y runs when x failed, from wherever x left the shell.
			const a: State = { cwd: st.cwd };
			this.stmt(cmd.x, a);
			const b: State = { cwd: union(a.cwd, a.hard ?? null) };
			this.stmt(cmd.y, b);
			st.cwd = union(a.cwd, b.cwd);
			st.hard = b.hard;
		} else if (op === 13 || op === 14) {
			// Pipe: each side runs in its own subshell.
			const pipeId = this.nextPipeId++;
			const leftStart = this.commands.length;
			this.stmt(cmd.x, { cwd: st.cwd });
			const rightStart = this.commands.length;
			this.stmt(cmd.y, { cwd: st.cwd });
			st.hard = st.cwd;
			for (const c of this.commands.slice(leftStart)) c.pipeId = pipeId;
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

	/** `shifts` is homeShifts before the call's redirects were read; a `~` or `$HOME` since then may not mean the home walked. */
	call(cmd: Node, redirs: Redirect[], st: State, textRedirs: boolean, shifts: number): void {
		st.hard = st.cwd;
		const assigns: string[] = [];
		for (const a of cmd.assigns ?? []) {
			const name = a.name?.value ?? "";
			if (DANGEROUS_ENV.has(name)) this.unknown.push(`assignment to ${name}`);
			if (a.array) this.unknown.push("array assignment");
			this.deepSubst([a.index, a.array], st);
			if (a.index) this.arith(numericArith(a.index));
			const v = a.value ? this.word(a.value, st) : "";
			// A variable holding a tart VM's address is not a hook or a path, so it does not make later commands ask.
			const vm = this.tartVars.get(name);
			assigns.push(`${name}=${v ?? (vm !== undefined && !(cmd.args ?? []).length ? `\x00tart:${vm}\x00` : DYN)}`);
		}
		const args: Node[] = cmd.args ?? [];
		if (args.length === 0) {
			if (redirs.some(opensFile)) this.unknown.push("redirect with no command");
			// A bare `X=1` changes an already exported X, or any X under set -a, for later commands.
			this.envSet.push(...assigns);
			return;
		}
		this.substProgs = [];
		const words = args.map((w) => this.word(w, st));
		const tart = words.map((w, i) => (w === null ? this.tartHost(args[i]) : undefined));
		const first = this.commands.length;
		const subst = this.substProgs;
		const textOnly = textRedirs && assigns.length === 0 && args.every(textWord) && optionSafe(words, args);
		this.simple(words, redirs, st, [], this.homeShifts !== shifts, assigns, subst, textOnly);
		if (tart.some((t) => t !== undefined)) {
			for (const c of this.commands.slice(first)) {
				if (c.via.length || !["ssh", "scp", "rsync"].includes(c.program)) continue;
				c.tart = Object.fromEntries(tart.flatMap((t, i) => (i > 0 && t !== undefined ? [[i - 1, t]] : [])));
			}
		}
	}

	/** `NAME=$(tart ip VM)` as a statement of its own, the only place the call names NAME: later `$NAME` is that VM's address. */
	private noteTartAssign(cmd: Node): void {
		if ((cmd.args ?? []).length) return;
		for (const a of cmd.assigns ?? []) {
			const name: string = a.name?.value ?? "";
			const parts: Node[] = a.value?.parts ?? [];
			const part = parts.length === 1 && parts[0].type === "DblQuoted" && !parts[0].dollar && parts[0].parts?.length === 1 ? parts[0].parts[0] : parts[0];
			const vm = parts.length === 1 ? tartVm(part) : undefined;
			const plain = /^[A-Za-z_][A-Za-z0-9_]*$/.test(name) && !a.index && !a.array && !a.append && !a.naked && !DANGEROUS_ENV.has(name);
			if (vm !== undefined && plain && mentionCount(this.root, name) === 1) this.tartVars.set(name, vm);
			else this.tartVars.delete(name);
		}
	}

	/** A word made of literal text and one tart VM address; the text before the address is `user@` or the address is quoted. */
	private tartHost(w: Node): string | undefined {
		let out = "";
		let vm: string | undefined;
		let quoted = false;
		const visit = (parts: Node[], inQuote: boolean): boolean =>
			parts.every((p) => {
				if ((p.type === "Lit" || (p.type === "SglQuoted" && !p.dollar)) && /^[\w.@:/-]*$/.test(p.value)) out += p.value;
				else if (p.type === "DblQuoted" && !p.dollar) return visit(p.parts ?? [], true);
				else {
					const name = p.type === "ParamExp" && plainParam(p) ? this.tartVars.get(p.param?.value) : tartVm(p);
					if (name === undefined || vm !== undefined) return false;
					vm = name;
					quoted = inQuote;
					out += `\x00tart:${name}\x00`;
				}
				return true;
			});
		if (!visit(w?.parts ?? [], false) || vm === undefined) return undefined;
		const before = out.slice(0, out.indexOf("\x00"));
		return quoted || /^[\w.-]+@$/.test(before) ? out : undefined;
	}

	simple(
		words: (string | null)[],
		redirs: Redirect[],
		st: State,
		via: string[],
		dynamicIn: boolean,
		assigns: string[],
		subst: string[],
		textOnly = false,
		wrapped: string[] = [],
	): void {
		if (words.length === 0) return;
		const first = words[0];
		if (first === null) {
			this.unknown.push("dynamic program name");
			return;
		}
		const fn = via.length === 0 && !dynamicIn ? this.funcs.get(first) : undefined;
		if (fn) {
			this.callFunction(first, fn, redirs, assigns, st);
			return;
		}
		const program = path.posix.basename(first);
		const rest = words.slice(1);
		if (via.length === 0 && CONTROL.has(first) && redirs.length === 0 && assigns.length === 0) return;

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
				this.simple(inner, redirs, st, [...via, program], dynamicIn || program === "xargs", assigns, subst, false, [...wrapped, ...rest.slice(0, i).map((w) => w ?? DYN)]);
				return;
			}
			// Bare wrapper (e.g. `env`, `xargs` -> echo): record it as is.
		}

		// `bash -c '<fixed script>'`: read the script as nested commands that inherit this call's
		// cwd, wrappers, env and redirects (so `> build.log` still counts as a write).
		// Only expand standard shell executables; non-standard paths like `./bash -c '...'` stay unexpanded.
		const standardShell = !first.includes("/") || PROGRAM_DIRS.some((d) => first === `${d}/${program}`);
		if (NESTED_SHELLS.has(program) && standardShell && !dynamicIn) {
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
				this.inlineShell = true;
				const start = this.commands.length;
				// A child shell sees neither this shell's functions nor its unexported variables.
				const [vars, funcs, bodies, called] = [this.vars, this.funcs, this.bodies, this.called];
				this.vars = new Map();
				this.funcs = new Map();
				this.bodies = new Map();
				this.called = new Set();
				this.stmts(file.stmts ?? [], { cwd: st.cwd });
				this.uncalledBodies();
				[this.vars, this.funcs, this.bodies, this.called] = [vars, funcs, bodies, called];
				this.wrapSince(start, via, assigns, redirs, wrapped);
				return;
			}
		}

		if (DECLARERS.has(program) && namerefFlags(rest)) this.unknown.push("nameref");
		if (DECLARERS.has(program) || program === "export" || program === "readonly") this.declOperands(rest);
		if (program === "unset" && rest.some((w) => w === null || this.funcs.has(w))) this.unknown.push("unset of a function");
		if (program === "eval" || program === "source" || program === ".") {
			this.unknown.push(program);
		}
		if (SHELLS.has(program)) {
			const pre = shellPreScriptArgs(rest);
			if (pre.options.some((w) => /^-[a-zA-Z]*c[a-zA-Z]*$/.test(w))) this.unknown.push(`${program} -c`);
			if (rest.some((w) => w === null)) this.unknown.push(`${program} with dynamic script`);
			if (subst.length) this.feeders.push(...subst);
		}

		const cmd: SimpleCommand = {
			program,
			argv0: first,
			args: rest.map((w) => w ?? DYN),
			cwd: null,
			redirects: redirs,
			dynamic: dynamicIn || rest.some((w) => w === null) || redirs.some((r) => r.target === null && isWriteRedirect(r)),
			via,
			assigns,
			envSet: [...this.envSet],
			...(dynamicIn ? { dynamicContext: true as const } : {}),
			...(wrapped.length ? { wrapperArgs: wrapped } : {}),
			...(textOnly && via.length === 0 ? { textOnly } : {}),
			bgEpoch: this.bgEpoch,
		};
		(st.cwd?.length ? st.cwd : [null]).forEach((cwd, i) => this.commands.push(i === 0 ? { ...cmd, cwd } : { ...cmd, cwd, alt: true }));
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

		if (program === "cd" || program === "pushd" || program === "popd") this.cds++;
		if (program === "cd" || program === "pushd") {
			// A cd that fails leaves the shell where it was.
			st.hard = st.cwd;
			const target = rest.find((w) => w === null || !w.startsWith("-"));
			if (rest.length === 0) st.cwd = this.plain ? [this.home] : null;
			else if (dynamicIn || target === undefined || target === null || target === "-") st.cwd = null;
			// A relative target follows CDPATH, which only an allowlisted statement before it leaves alone.
			else if (searchesCdpath(target) && (this.cdpath || !this.plain)) st.cwd = null;
			else st.cwd = resolveAll(st.cwd, target, this.home);
		} else if (program === "popd") {
			st.cwd = st.hard = null;
		}
	}

	/** A declaration evaluates a subscript in an operand, and with `-i` every value, as arithmetic. A computed operand may hold either. */
	private declOperands(operands: (string | null)[]): void {
		if (operands.some((o) => o === null || o.includes("[") || /^-[^-]*i/.test(o))) this.unknown.push("subscript, integer or computed operand in a declaration");
	}

	/** `printf -v NAME` assigns NAME in this shell, like a bare `NAME=...`. */
	private printfVar(rest: (string | null)[]): void {
		const opt = rest[0];
		if (opt === null) {
			this.envSet.push(`${DYN}=${DYN}`);
			return;
		}
		if (!opt?.startsWith("-v")) return;
		const name = opt === "-v" ? rest[1] : opt.slice(2);
		const format = rest.slice(opt === "-v" ? 2 : 1);
		if (!name || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
			this.unknown.push("printf -v with an unchecked name");
			return;
		}
		if (DANGEROUS_ENV.has(name)) this.unknown.push(`assignment to ${name}`);
		// A format with no `%` or `\` and no operands assigns itself, as `NAME=format` would.
		const value = format.length === 1 && format[0] !== null && !/[%\\]/.test(format[0]) ? format[0] : DYN;
		this.envSet.push(`${name}=${value}`);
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
						if (!this.plain) this.homeShifts++;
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
				const simple = plainParam(p);
				const name = p.param?.value;
				if (simple && this.vars.has(name)) {
					const v = this.vars.get(name) ?? null;
					// Unquoted, the value is split and globbed again.
					return v !== null && (quoted || /^[^\s*?[\]]+$/.test(v)) ? v : null;
				}
				if (simple && name === "HOME") {
					if (!this.plain) this.homeShifts++;
					return this.home;
				}
				if (simple && name === "PWD") return single(st.cwd);
				if (!simple) {
					this.deepSubst(p, st);
					if (p.index && !/^[@*]$/.test(literalText(p.index) ?? "")) this.arith(numericArith(p.index));
					if (p.slice) this.arith(numericArith(p.slice));
				}
				return null;
			}
			case "CmdSubst":
			case "ProcSubst": {
				// `wait` does not wait for a process substitution.
				if (p.type === "ProcSubst") this.backgrounds++;
				// Bash 5.3 runs `${ cmd; }` and `${| cmd; }` in the current shell, so their assignments and cd persist.
				if (currentShell(p)) this.unknown.push("current-shell command substitution");
				// A nested call replaces substProgs, so keep the outer list and add to it, or only the last substitution counts.
				const outer = this.substProgs;
				const start = this.commands.length;
				this.subshell(() => this.stmts(p.stmts ?? [], { cwd: st.cwd }));
				this.substProgs = outer;
				for (const c of this.commands.slice(start)) outer.push(c.program);
				return null;
			}
			default:
				this.deepSubst(p, st);
				if (p.type === "ArithmExp") this.arith(numericArith(p.x));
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
		const v = r.word ? this.unshifted(() => this.word(r.word, st)) : null;
		if (op === "<<<") return { op, target: null };
		if (v === null) return { op, target: null };
		if ((op === ">&" || op === "<&") && /^([0-9]+|-)$/.test(v)) return { op, target: `&${v}` };
		const targets = resolveAll(st.cwd, v, this.home);
		// One redirect stands for every copy of the command, so a target that differs by dir stays unknown.
		if (targets !== null && targets.length > 1) this.unknown.push("relative redirect after a cd that may have failed");
		return { op, target: single(targets), word: v };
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

/** cd and pushd look an expanded target up in CDPATH unless it starts with `/`, `.` or `..`. */
export function searchesCdpath(target: string): boolean {
	return !/^(\/|\.\.?(\/|$))/.test(target);
}

/** Variables that steer where a relative or `~` cd target lands, or how the shell reads what follows. */
const CD_STEERING = new Set(["CDPATH", "HOME", "BASHOPTS", "SHELLOPTS", "BASH_ENV"]);
const BASH_BUILTINS = new Set([
	"alias", "bg", "bind", "break", "builtin", "caller", "cd", "command", "compgen", "complete", "compopt", "continue", "declare",
	"dirs", "disown", "echo", "enable", "eval", "exec", "exit", "export", "false", "fc", "fg", "getopts", "hash", "help", "history",
	"jobs", "kill", "let", "local", "logout", "mapfile", "popd", "printf", "pushd", "pwd", "read", "readarray", "readonly", "return",
	"set", "shift", "shopt", "source", "suspend", "test", "times", "trap", "true", "type", "typeset", "ulimit", "umask", "unalias",
	"unset", "wait", ".", ":", "[",
]);
/** Wrappers that pass `NAME=value` words on as the environment of the program they run. */
const ENV_PASSERS = new Set(["env", "sudo", "doas"]);
/** Builtins that assign no variable whatever their words are. */
const TEXT_BUILTINS = new Set(["echo", ":", "true", "false"]);
/** Builtins that assign no variable when every word is literal and none is `-v`. */
const PLAIN_BUILTINS = new Set(["echo", "printf", "true", "false", ":", "pwd", "test", "[", "set", "cd", "pushd", "popd", "dirs"]);

/** Text of a word with no expansion at all, or null. */
function literalText(w: Node): string | null {
	let out = "";
	for (const p of w?.parts ?? []) {
		if (p.type === "SglQuoted" && !p.dollar) out += p.value;
		else if (p.type === "Lit" && !/[$`\\]/.test(p.value)) out += p.value;
		else if (p.type === "DblQuoted" && !p.dollar && (p.parts ?? []).every((q: Node) => q.type === "Lit" && !/[$`\\]/.test(q.value))) {
			out += (p.parts ?? []).map((q: Node) => q.value).join("");
		} else return null;
	}
	return out;
}

/** The transport probe must see exactly the argv the local shell will pass, including SSH's command for Match. */
export function hasLiteralArgv(text: string, c: SimpleCommand): boolean {
	const stmts = shParse(text).stmts;
	if (stmts?.length !== 1) return false;
	const cmd = stmts[0].cmd;
	if (cmd?.type !== "CallExpr" || cmd.assigns?.length) return false;
	const argv = [c.argv0, ...c.args];
	return cmd.args?.length === argv.length && cmd.args.every((word, i) => oneField(word) && literalText(word) === argv[i]);
}

/** Some operand may be `-n`: a flag holding n, or one not known statically. */
function namerefFlags(words: (string | null)[]): boolean {
	return words.some((w) => w === null || /^-[^-]*n/.test(w));
}

/** A word whose expansions only stand for text: literals, a plain `$name`, and `$(...)` or `<(...)`, whose commands are walked. */
function textWord(w: Node): boolean {
	return (w?.parts ?? []).every(textPart);
}

function textPart(p: Node): boolean {
	if (p.type === "Lit" || p.type === "SglQuoted" || p.type === "ProcSubst") return true;
	if (p.type === "CmdSubst") return !currentShell(p);
	if (p.type === "DblQuoted") return (p.parts ?? []).every(textPart);
	return p.type === "ParamExp" && plainParam(p);
}

/** `${ cmd; }` or `${| cmd; }`: bash 5.3 runs the commands in the current shell, not a subshell. */
function currentShell(p: Node): boolean {
	return p.type === "CmdSubst" && (p.tempFile || p.replyVar);
}

/** Quoted scalar expansions and literal words without glob or brace expansion produce one field. */
function oneField(w: Node): boolean {
	return (w?.parts ?? []).every(
		(p: Node) =>
			p.type === "SglQuoted" ||
			(p.type === "Lit" && !/[*?[{}]/.test(p.value)) ||
			(p.type === "DblQuoted" && !(p.parts ?? []).some((q: Node) => q.type === "ParamExp" && (!plainParam(q) || q.param?.value === "@"))),
	);
}

/**
 * `printf -v` and `test -v` take a variable name, and a subscript in that name runs code (`test -v 'a[$(id)]'`). An
 * unresolved first word of printf may be `-v`. In test and `[`, an unresolved word can only act as `-v` on a name
 * when it may split, or when the word after it is unresolved too; a literal `-v`, `-R` or `[` is refused outright.
 */
function optionSafe(words: (string | null)[], args: Node[]): boolean {
	const program = words[0] === null ? "" : path.posix.basename(words[0]);
	if (program === "printf") return words[1] !== null;
	if (program !== "test" && program !== "[") return true;
	const end = program === "[" && words.at(-1) === "]" ? words.length - 1 : words.length;
	for (let i = 1; i < end; i++) {
		const w = words[i];
		if (w !== null) {
			if (w === "-v" || w === "-R" || w.includes("[")) return false;
		} else if (!oneField(args[i]) || words[i - 1] === null) return false;
	}
	return true;
}

/** `NAME=word` with a literal name that does not steer cd and a literal value. */
function plainAssign(a: Node): boolean {
	const name: string = a.name?.value ?? "";
	if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) || CD_STEERING.has(name)) return false;
	return !a.index && !a.array && !a.append && !a.naked && (!a.value || textWord(a.value));
}

/**
 * A statement that cannot change CDPATH or HOME: plain assignments, or a literal simple command that is not a builtin able
 * to assign. Listing every way bash can assign a variable is not possible (`[[ -v a[x] ]]` assigns through arithmetic), so
 * anything off this list counts as a change.
 */
function plainStmt(s: Node): boolean {
	// `{name}>file` assigns name an fd number.
	const plainRedir = (r: Node) => /^[0-9]*$/.test(r.n?.value ?? "") && literalText(r.word) !== null && (!r.hdoc || literalText(r.hdoc) !== null);
	if (!(s.redirs ?? []).every(plainRedir)) return false;
	const cmd = s.cmd;
	// These hold only statements, each judged when walked.
	if (["BinaryCmd", "Block", "Subshell", "TimeClause", "IfClause", "WhileClause", "FuncDecl"].includes(cmd.type)) return true;
	// A loop over words assigns only its variable.
	if (cmd.type === "ForClause") return !cmd.select && cmd.loop?.type === "WordIter" && !CD_STEERING.has(cmd.loop.name?.value) && (cmd.loop.items ?? []).every(textWord);
	if (cmd.type !== "CallExpr" || !(cmd.assigns ?? []).every(plainAssign)) return false;
	const args: Node[] = cmd.args ?? [];
	const words: (string | null)[] = args.map(literalText);
	if (words.length === 0) return true;
	if (words[0] === null) return false;
	// `env CDPATH=x` and `sudo HOME=x` set the variable for the program they run.
	if (words.some((w) => w !== null && w.includes("=") && CD_STEERING.has(w.split("=", 1)[0]))) return false;
	const program = path.posix.basename(words[0]);
	if (!BASH_BUILTINS.has(program)) {
		// A program outside the shell assigns nothing here, and text-only words expand without assigning. A wrapper that passes assignments on needs them literal.
		return args.every(textWord) && (words.every((w) => w !== null) || !words.some((w) => w !== null && ENV_PASSERS.has(path.posix.basename(w))));
	}
	if (TEXT_BUILTINS.has(program)) return args.every(textWord);
	const lookup = program === "command" && commandLookup(words.slice(1));
	if (!PLAIN_BUILTINS.has(program) && !lookup) return false;
	// A builtin reads `name[x]` and `-v name` as variables to set or test.
	return words.every((w) => w !== null && (w === "[" || w === "]" || !/[[\]{}]/.test(w)) && (lookup || !w.startsWith("-v")));
}

/** Arithmetic whose every operand is a literal number. A name is read as an expression of its own, and its subscript can run code. */
function numericArith(n: Node): boolean {
	if (!n || typeof n !== "object") return true;
	if (Array.isArray(n)) return n.every(numericArith);
	if (n.type === "Word") return (n.parts ?? []).every((p: Node) => p.type === "Lit" && /^([0-9]+|0[xX][0-9a-fA-F]+)$/.test(p.value));
	return Object.entries(n).every(([k, v]) => k === "type" || numericArith(v));
}

/** `[[ ]]` reads the operands of -eq, -ne, -le, -ge, -lt and -gt as arithmetic, and the name after -v or -R may carry a subscript. */
function testArith(n: Node): boolean {
	if (!n || typeof n !== "object") return true;
	if (Array.isArray(n)) return n.every(testArith);
	if (n.type === "BinaryTest" && n.op >= 133 && n.op <= 138) return numericArith(n.x) && numericArith(n.y);
	if (n.type === "UnaryTest" && (n.op === 127 || n.op === 128)) return /^[A-Za-z_][A-Za-z0-9_]*$/.test(literalText(n.x) ?? "");
	if (n.type === "Word") return true;
	return Object.entries(n).every(([k, v]) => k === "type" || testArith(v));
}

/** `$x` or `${x}`, with no operator. */
function plainParam(p: Node): boolean {
	return !p.exp && !p.slice && !p.repl && !p.length && !p.excl && !p.index && !p.nestedParam;
}

/** Body names the variable other than as a plain `$name` read: an assignment, `read name`, `${name:=x}`, a nested loop. */
function mentions(node: Node, name: string): boolean {
	return mentionCount(node, name) > 0;
}

/** How many places name the variable other than as a plain `$name` read. A function declaration counts as two, since its calls are not followed. */
function mentionCount(node: Node, name: string): number {
	if (!node || typeof node !== "object") return 0;
	if (Array.isArray(node)) return node.reduce((n: number, c: Node) => n + mentionCount(c, name), 0);
	if (node.type === "ParamExp" && plainParam(node) && node.param?.value === name) return 0;
	if (node.type === "FuncDecl") return 2;
	if (node.type === "Lit" && typeof node.value === "string" && new RegExp(`(^|[^A-Za-z0-9_])${name}($|[^A-Za-z0-9_])`).test(node.value)) return 1;
	return Object.entries(node).reduce((n, [k, v]) => (k === "type" ? n : n + mentionCount(v, name)), 0);
}

/** The VM of a substitution that is exactly `tart ip VM`, with literal words and nothing else. */
function tartVm(p: Node): string | undefined {
	if (p?.type !== "CmdSubst" || currentShell(p) || p.stmts?.length !== 1) return undefined;
	const s = p.stmts[0];
	const cmd = s.cmd;
	if (s.background || s.negated || s.redirs?.length || cmd?.type !== "CallExpr" || cmd.assigns?.length || cmd.args?.length !== 3) return undefined;
	const [prog, sub, vm] = cmd.args.map(literalText);
	return prog === "tart" && sub === "ip" && vm !== null && TART_VM.test(vm) ? vm : undefined;
}

/** Whether `set`'s words leave errexit on, read left to right as bash does. A word not known statically counts as off. */
function setsErrexit(rest: (string | null)[]): boolean {
	let on = false;
	for (let j = 0; j < rest.length; j++) {
		const w = rest[j];
		if (w === null) return false;
		if (w === "--" || w === "-" || !/^[-+]/.test(w)) break;
		for (const f of w.slice(1)) {
			if (f === "e") on = w[0] === "-";
			else if (f === "o") {
				const name = rest[++j];
				if (name === null) return false;
				if (name === "errexit") on = w[0] === "-";
			}
		}
	}
	return on;
}

/**
 * errexit holds for the whole call only when its first statement is a plain `set` that turns it on and nothing else in
 * the call (any depth) can change shell options. The walker never follows `set` itself.
 */
function callErrexit(text: string, stmts: Node[]): boolean {
	const first = stmts[0];
	const cmd = first?.cmd;
	if (!cmd || cmd.type !== "CallExpr" || first.negated || first.background || first.redirs?.length || cmd.assigns?.length) return false;
	const words = (cmd.args ?? []).map((w: Node) => ((w.parts ?? []).every((p: Node) => p.type === "Lit") ? (w.parts ?? []).map((p: Node) => p.value).join("") : null));
	if (words[0] !== "set" || !setsErrexit(words.slice(1))) return false;
	return (text.match(/\b(?:set|shopt)\b|SHELLOPTS|BASHOPTS/g) ?? []).length === 1;
}

/**
 * What one round of `for x in <item>` binds x to, or null when unknown. Braces expand to several words. A glob item
 * stands for each file it matches, so it is kept only after a literal prefix that no match can turn into an option
 * or into `.`/`..`.
 */
function loopValue(v: string): string | null {
	if (/[{}]/.test(v)) return null;
	if (!/[*?[]/.test(v)) return v;
	if (/^[-*?[]/.test(v) || /(^|\/)\.[^/]*[*?[]/.test(v)) return null;
	return v;
}

/** The redirect opens a file other than /dev/null: not a heredoc, here-string or fd copy. */
const opensFile = (r: Redirect) => !(r.target === null && r.op.startsWith("<<")) && r.target !== "/dev/null" && !r.target?.startsWith("&");

export function isWriteRedirect(r: Redirect): boolean {
	return r.op.startsWith(">") || r.op.startsWith("&>") || r.op === "<>";
}

const SHELL_VALUE_LONG_OPTS = new Set(["--rcfile", "--init-file"]);

export interface ShellPreScript {
	/** Option tokens before `--` and before the first positional script operand (excluding option values such as `pipefail` after `-o`). */
	options: string[];
	/** First positional script operand, if present (`null` or `DYN` when dynamic). */
	operand?: string | null;
	/** Index of `operand` in `args`, or -1 if none. */
	operandIndex: number;
}

/** Parse shell options before `--` or the first positional script operand (handling `-o <opt>` / `+o <opt>` and `--rcfile`/`--init-file`). */
export function shellPreScriptArgs(args: readonly (string | null)[]): ShellPreScript {
	const options: string[] = [];
	let i = 0;
	while (i < args.length) {
		const a = args[i];
		if (a === null || a === DYN) {
			return { options, operand: a, operandIndex: i };
		}
		if (a === "--") {
			return i + 1 < args.length
				? { options, operand: args[i + 1], operandIndex: i + 1 }
				: { options, operandIndex: -1 };
		}
		if (a === "-") {
			return { options, operand: "-", operandIndex: i };
		}
		if (a.startsWith("--")) {
			options.push(a);
			i += SHELL_VALUE_LONG_OPTS.has(a) ? 2 : 1;
			continue;
		}
		if (a.length > 1 && (a.startsWith("-") || a.startsWith("+"))) {
			options.push(a);
			// `-o <opt>`, `+o <opt>`, `-O <shopt>`, `+O <shopt>`, or short-flag clusters ending in `o`/`O` take the next word.
			i += /^[-+][a-zA-Z]*[oO]$/.test(a) ? 2 : 1;
			continue;
		}
		return { options, operand: a, operandIndex: i };
	}
	return { options, operandIndex: -1 };
}

/** An interpreter invoked with no script argument reads its program from stdin. */
export function readsScriptFromStdin(c: SimpleCommand): boolean {
	if (!INTERPRETERS.has(c.program) && !/^python[0-9.]*$/.test(c.program)) return false;
	if (SHELLS.has(c.program)) {
		const { options, operand } = shellPreScriptArgs(c.args);
		if (options.some((a) => /^-[a-zA-Z]*s[a-zA-Z]*$/.test(a))) return true;
		if (operand === undefined) {
			return !options.some((a) => /^-[a-zA-Z]*c[a-zA-Z]*$/.test(a) || a === "--version" || a === "-V" || a === "--help");
		}
		return operand === "-";
	}
	const positional = c.args.filter((a) => !a.startsWith("-") || a === "-");
	if (positional.length === 0) {
		// `python -c x`, `node -e x`: code is an argument, not stdin.
		return !c.args.some((a) => /^-[a-zA-Z]*[ce]$/.test(a) || a === "--eval" || a === "-p" || a === "--version" || a === "-V" || a === "--help");
	}
	return positional[0] === "-";
}

/** Top-level statement that is a plain, unconditional bare `wait` with no arguments, assignments, or redirects. */
function isBareWaitStmt(s: Node): boolean {
	return (
		!s?.background &&
		!s?.negated &&
		!(s?.redirs?.length) &&
		s?.cmd?.type === "CallExpr" &&
		!(s.cmd.assigns?.length) &&
		s.cmd.args?.length === 1 &&
		s.cmd.args[0].parts?.length === 1 &&
		s.cmd.args[0].parts[0].type === "Lit" &&
		s.cmd.args[0].parts[0].value === "wait"
	);
}

/** Parse a bash command line. Never throws: parser errors give UNKNOWN. */
export function parseCommand(text: string, cwd: string, env: Pick<Env, "home" | "cdpath">): ParseResult {
	let file: Node;
	try {
		file = shParse(text);
	} catch (e) {
		return { ok: false, budgetExhausted: false, commands: [], unknown: [`parse error: ${String(e).slice(0, 120)}`], shellFeeders: [], detached: false };
	}
	const stmts: Node[] = file.stmts ?? [];
	const walk = (errexit: boolean) => {
		const w = new Walker(env.home, env.cdpath);
		w.setRoot(stmts);
		w.stmts(stmts, { cwd: [cwd], errexit });
		w.uncalledBodies();
		return w;
	};
	const errexit = callErrexit(text, stmts);
	let w = walk(errexit);
	// A `set` or `shopt` the text scan missed (`s'e't +e`) still shows as a program; then errexit is off everywhere.
	if (errexit && !w.budgetExhausted && w.commands.filter((c) => !c.alt && (c.program === "set" || c.program === "shopt")).length > 1) w = walk(false);
	// A bare `wait` as the last statement waits for jobs started at the top level, not those of a subshell or block.
	const last = stmts.at(-1);
	const shadowed = w.waitShadowed || w.commands.some((c) => c.program === "enable" || c.program === "alias");
	const waits = !shadowed && !last?.background && last?.cmd?.type === "CallExpr" && last.cmd.args?.length === 1 && last.cmd.args[0].parts?.length === 1 && last.cmd.args[0].parts[0].value === "wait";
	const topBackgrounds = stmts.filter((s) => s.background).length;
	const detached = w.backgrounds > 0 && !(waits && w.backgrounds === topBackgrounds);
	if (w.backgrounds === 0 || shadowed || w.backgrounds !== topBackgrounds) {
		for (const c of w.commands) delete c.bgEpoch;
	}
	return {
		ok: w.unknown.length === 0,
		budgetExhausted: w.budgetExhausted,
		commands: w.commands,
		unknown: w.unknown,
		shellFeeders: w.feeders,
		detached,
		...(w.backgrounds > 0 ? { hasBackground: true } : {}),
		...(w.inlineShell ? { inlineShell: true } : {}),
	};
}

/** Short display form, e.g. `pnpm test --filter web @/repo`. */
export function showCommand(c: SimpleCommand): string {
	const args = c.args.map((a) => (a === DYN ? "<dynamic>" : /\s/.test(a) ? JSON.stringify(a) : a));
	const via = c.via.length ? `${c.via.join(" ")} ` : "";
	return `${via}${[c.program, ...args].join(" ")}`;
}
