/**
 * Forge reads: gh subcommands that only read, and git fetch / ls-remote to a known transport. They reach the
 * network, so they keep the net tag (taint, provenance, Jev), but they need no rule. Exact tables: an unknown
 * subcommand, flag or operand shape is not a read.
 */
import { parse as shParse } from "sh-syntax/sync";
import { type Env, envDisplayOnly, envKeepsReadonly, sensitiveTags, standardProgram, type Tag, within, writeTargets } from "./effects.ts";
import { DYN, type ParseResult, type SimpleCommand } from "./parse.ts";

/** A flag and whether it takes the next argument (or `=value`) as its value. */
type Flags = Record<string, "value" | "bool">;
interface Read {
	flags: Flags;
	/** Most operands the subcommand takes (after flags and their values are removed). */
	operands: number;
}

/** OWNER/REPO with no HOST/ part: gh sends GH_ENTERPRISE_TOKEN to any host named there. */
const REPO = /^[\w.-]+\/[\w.-]+$/;

const V = "value";
const B = "bool";
const OUT: Flags = { "-R": V, "--repo": V, "--json": V, "-q": V, "--jq": V, "-t": V, "--template": V };
const LIST: Flags = { ...OUT, "-L": V, "--limit": V };

const GH_READS: Record<string, Read> = {
	"pr view": { flags: { ...OUT, "-c": B, "--comments": B }, operands: 1 },
	"pr list": { flags: { ...LIST, "-s": V, "--state": V, "-B": V, "--base": V, "-H": V, "--head": V, "-A": V, "--author": V, "-l": V, "--label": V, "-S": V, "--search": V, "-a": V, "--assignee": V, "-d": B, "--draft": B }, operands: 0 },
	"pr checks": { flags: { ...OUT, "--watch": B, "--fail-fast": B, "--required": B, "-i": V, "--interval": V }, operands: 1 },
	"pr diff": { flags: { "-R": V, "--repo": V, "--name-only": B, "--patch": B, "--color": V }, operands: 1 },
	"pr status": { flags: OUT, operands: 0 },
	"issue view": { flags: { ...OUT, "-c": B, "--comments": B }, operands: 1 },
	"issue list": { flags: { ...LIST, "-s": V, "--state": V, "-A": V, "--author": V, "-l": V, "--label": V, "-S": V, "--search": V, "-a": V, "--assignee": V, "-m": V, "--milestone": V }, operands: 0 },
	"issue status": { flags: OUT, operands: 0 },
	"run view": { flags: { ...OUT, "--log": B, "--log-failed": B, "--exit-status": B, "-v": B, "--verbose": B, "-j": V, "--job": V, "-a": V, "--attempt": V }, operands: 1 },
	"run list": { flags: { ...LIST, "-b": V, "--branch": V, "-w": V, "--workflow": V, "-e": V, "--event": V, "-s": V, "--status": V, "-c": V, "--commit": V, "-u": V, "--user": V, "--created": V, "-a": B, "--all": B }, operands: 0 },
	"run watch": { flags: { "-R": V, "--repo": V, "--exit-status": B, "--compact": B, "-i": V, "--interval": V }, operands: 1 },
	"release view": { flags: OUT, operands: 1 },
	"release list": { flags: { ...LIST, "--exclude-drafts": B, "--exclude-pre-releases": B, "-O": V, "--order": V }, operands: 0 },
	"repo view": { flags: { ...OUT, "-b": V, "--branch": V }, operands: 1 },
	// GET only: no -X/--method, no -f/-F/--field/--raw-field/--input, no headers (one can override the method).
	api: { flags: { "-q": V, "--jq": V, "-t": V, "--template": V, "--paginate": B, "--slurp": B, "-i": B, "--include": B, "--silent": B, "--cache": V }, operands: 1 },
};

/** The operands of args, or undefined when an argument is not in flags or a value flag has no value. */
function operandsOf(args: string[], flags: Flags): string[] | undefined {
	const out: string[] = [];
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (!a.startsWith("-")) {
			out.push(a);
			continue;
		}
		const eq = a.startsWith("--") ? a.indexOf("=") : -1;
		const kind = flags[eq < 0 ? a : a.slice(0, eq)];
		if (kind === undefined || (kind === B && eq >= 0)) return undefined;
		if (kind === V && eq < 0 && ++i >= args.length) return undefined;
	}
	return out;
}

function ghRead(args: string[]): boolean {
	const pair = `${args[0]} ${args[1]}`;
	const [key, rest] = GH_READS[pair] ? [pair, args.slice(2)] : [args[0], args.slice(1)];
	const read = GH_READS[key];
	const ops = read && operandsOf(rest, read.flags);
	if (!ops || ops.length > read.operands) return false;
	if (key === "repo view") return ops.every((o) => REPO.test(o) || onGithub(o));
	if (key !== "api") return ops.every((o) => !o.includes("://") || onGithub(o));
	return ops.length === 1 && ops[0] !== "graphql" && !ops[0].includes("://") && !ops[0].startsWith("//");
}

/** An https URL on github.com itself: gh sends GH_ENTERPRISE_TOKEN to any other host an operand names. */
function onGithub(operand: string): boolean {
	const u = URL.parse(operand);
	return u !== null && u.protocol === "https:" && u.hostname === "github.com" && !u.port && !u.username && !u.password;
}

const FETCH_FLAGS: Flags = { "-q": B, "--quiet": B, "-v": B, "--verbose": B, "-t": B, "--tags": B, "-n": B, "--no-tags": B, "--all": B, "--dry-run": B };
const LS_REMOTE_FLAGS: Flags = { "-q": B, "--quiet": B, "-h": B, "--heads": B, "-b": B, "--branches": B, "-t": B, "--tags": B, "--refs": B, "--symref": B, "--exit-code": B };
/** A configured remote's name, or a URL on https, ssh or git. No `<helper>::` (ext::, fd::) and no host that reads as an option. */
const REMOTE = /^([A-Za-z0-9][\w.-]*|(https|ssh|git|git\+ssh|ssh\+git):\/\/([\w.~%-]+@)?[A-Za-z0-9][\w.-]*(:\d+)?(\/\S*)?|([\w.-]+@)?[A-Za-z0-9][\w.-]*:(?!\/\/)\S*)$/;
/** A ref to fetch into FETCH_HEAD: no `:dst` (writes a local ref), no leading `+` (forces), no wildcard. */
const FETCH_REF = /^[A-Za-z0-9][\w./-]*$/;
const LS_PATTERN = /^[\w*][\w./*-]*$/;

function gitRemoteRead(args: string[]): boolean {
	const sub = args[0];
	const fetch = sub === "fetch";
	if (!fetch && sub !== "ls-remote") return false;
	const ops = operandsOf(args.slice(1), fetch ? FETCH_FLAGS : LS_REMOTE_FLAGS);
	if (!ops) return false;
	const [remote, ...refs] = ops;
	if (remote !== undefined && (remote.includes("::") || !REMOTE.test(remote))) return false;
	return refs.every((r) => (fetch ? FETCH_REF : LS_PATTERN).test(r));
}


function repoOnGithub(args: string[]): boolean {
	return args.every((a, i) => {
		if (a.startsWith("--repo=")) return REPO.test(a.slice(7));
		return !(a === "-R" || a === "--repo") || REPO.test(args[i + 1] ?? "");
	});
}

/** Builtins that set, unset or export a variable, run code in this shell, or change its directory or options. */
const ENV_PROGRAMS = new Set(["export", "declare", "typeset", "readonly", "local", "read", "mapfile", "readarray", "set", "source", ".", "eval", "unset", "cd", "pushd", "popd"]);
/** Syntax that sets a variable or exports one without a command of its own: `export X`, `((X=1))`, `${X:=v}`. */
const ENV_NODES = new Set(["DeclClause", "ArithmCmd", "ArithmExp", "LetClause"]);

// biome-ignore lint: AST nodes are loosely typed here on purpose.
function setsVariable(node: any): boolean {
	if (Array.isArray(node)) return node.some(setsVariable);
	if (!node || typeof node !== "object") return false;
	if (ENV_NODES.has(node.type) || (node.type === "ParamExp" && node.exp)) return true;
	return Object.values(node).some(setsVariable);
}

function keepsEnv(c: SimpleCommand): boolean {
	if (c.program === "printf") return c.args[0] !== undefined && c.args[0] !== DYN && !c.args[0].startsWith("-");
	return !ENV_PROGRAMS.has(c.program) && c.envSet.length === 0;
}

/**
 * No statement of the call can change the environment its commands inherit. Decided by shape, not by tracing
 * what each statement sets: the parser does not follow `export X` after `printf -v X`, nor `declare -n`.
 */
export function callKeepsEnv(text: string, parsed: ParseResult): boolean {
	let file: { stmts?: unknown[] };
	try {
		file = shParse(text);
	} catch {
		return false;
	}
	return !setsVariable(file.stmts) && parsed.commands.every(keepsEnv);
}

/**
 * The command only reads from a forge. git fetch also updates remote-tracking refs, so it must run in the
 * project. Its remote name resolves through .git/config, the same trust `git status` gives core.fsmonitor.
 * A read sends the gh token or the git credential helper's secret, so the call around it may not change the
 * environment (envFixed, from callKeepsEnv) and its own prefix may only set display names: a proxy, CA bundle,
 * host or config variable could hand that secret to someone else.
 */
export function forgeRead(c: SimpleCommand, envFixed: boolean, tags: Set<Tag>, env: Env): boolean {
	if (!envFixed || !standardProgram(c) || c.dynamic || c.via.length > 0 || c.cwd === null || !envKeepsReadonly(c)) return false;
	if (writeTargets(c, env).length > 0 || tags.has("destructive") || sensitiveTags(tags).some((t) => t !== "net")) return false;
	if (!c.assigns.every(envDisplayOnly)) return false;
	if (c.program === "gh") return repoOnGithub(c.args) && ghRead(c.args);
	return c.program === "git" && within(c.cwd, env.root) && gitRemoteRead(c.args);
}
