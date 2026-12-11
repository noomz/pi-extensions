/**
 * Closed rule language over parsed calls, with hand-written decision
 * procedures: matches(), contains() (b ⊆ a, sound: false when unsure),
 * overlaps() (sound over-approximation) and conflicts(). test/z3.test.ts checks
 * contains() and overlaps() against Z3; src/rules-z3.md explains how.
 */
import path from "node:path";
import { ambiguousSubcommand, type Env, flagHits, flagsOf, onceOnly, pathArgs, positional, readonlyPossible, readTargets, tagsOf, within, writeTargets } from "./effects.ts";
import { protectedWrite } from "./harddeny.ts";
import { codeBearingWrite } from "./code-bearing.ts";
import { projectFileReview } from "./trusted-dirs.ts";
import { DYN, type SimpleCommand } from "./parse.ts";
import { REMOTE_ENV, remoteReadonly } from "./remote.ts";

export type Effect = "allow" | "deny" | "ask";
export type ToolName = "bash" | "edit" | "write" | "*";

export interface Rule {
	effect: Effect;
	tool: ToolName;
	/** bash: program basename. */
	program?: string;
	/** bash: required leading positional args (argv[0] is the subcommand). */
	argv?: string[];
	/**
	 * bash: false = positional args must equal argv exactly and every flag must
	 * be in flags.allow; true = more args may follow argv.
	 */
	extraArgs?: boolean;
	flags?: { allow?: string[]; deny?: string[] };
	/** Absolute glob: `/a/b/**`, `/a/b/*`, or an exact path. Undefined = anywhere. */
	pathGlob?: string;
	/** bash: whether network access is allowed. Default false. */
	net?: boolean;
	/**
	 * bash: ssh destination the commands run on (`build-mac`, `user@build-mac`). An allow
	 * rule with a host covers only commands on that host; one without covers only
	 * local commands. Deny/ask rules without a host apply on every host.
	 */
	host?: string;
	/** With host and no program: every read-only command on that host (trust). */
	readonly?: true;
}

/** One call reduced to what rules talk about. */
export type Subject =
	| { tool: "bash"; cmd: SimpleCommand; outer?: SimpleCommand; host?: string; envFixed?: true }
	| { tool: "edit" | "write"; path: string };

// ---------------------------------------------------------------------------
// Globs
// ---------------------------------------------------------------------------

function globRe(glob: string): RegExp {
	let re = "";
	for (let i = 0; i < glob.length; i++) {
		const ch = glob[i];
		if (ch === "*" && glob[i + 1] === "*") {
			// `/**` matches the directory itself and everything below it.
			if (glob[i + 2] === undefined && re.endsWith("/")) re = `${re.slice(0, -1)}(/.*)?`;
			else re += ".*";
			i++;
		} else if (ch === "*") re += "[^/]*";
		else if (ch === "?") re += "[^/]";
		else re += ch.replace(/[.+^${}()|[\]\\]/g, "\\$&");
	}
	// "s": "**" must cross a newline, as "*" and "?" ("[^/]") do, or dir/** would not contain dir/*.
	// "u": "?" and "[^/]" read one code point, as the Dafny model and the Z3 encoding do, not half a surrogate pair.
	return new RegExp(`^${re}$`, "su");
}

export function globMatch(glob: string, p: string): boolean {
	return globRe(glob).test(p);
}

function literalPrefix(glob: string): string {
	const i = glob.search(/[*?]/);
	return i < 0 ? glob : glob.slice(0, i);
}

/** Every path matched by b is matched by a. Sound: false when not provable. */
export function globContains(a: string, b: string): boolean {
	if (a === b) return true;
	if (a.endsWith("/**") && !/[*?]/.test(a.slice(0, -3))) {
		const dir = a.slice(0, -3);
		const pre = literalPrefix(b);
		if (pre.includes("..")) return false;
		// A wildcard must start below dir: `dir*` also matches the sibling `dirX`.
		// Exact: within() treats a dir ending in "/" as the directory, but the glob `/x//**` does not match `/x/foo`.
		return pre === b ? b === dir || b.startsWith(`${dir}/`) : pre.startsWith(`${dir}/`);
	}
	if (!/[*?]/.test(b)) return globMatch(a, b);
	return false;
}

/** Some path may match both. Sound over-approximation. */
export function globOverlaps(a: string, b: string): boolean {
	const pa = literalPrefix(a);
	const pb = literalPrefix(b);
	return pa.startsWith(pb) || pb.startsWith(pa);
}

// ---------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------

function toolOk(rule: Rule, tool: string): boolean {
	return rule.tool === "*" || rule.tool === tool;
}

/**
 * Does rule cover subject? Allow rules never match dynamic commands. Deny and
 * ask rules over-approximate: an unresolved argument matches anything.
 */
export function matches(rule: Rule, s: Subject, env: Env): boolean {
	if (!toolOk(rule, s.tool)) return false;
	if (s.tool !== "bash") {
		// A readonly (trust host) rule covers read-only commands, never file writes.
		if (rule.readonly || rule.program || rule.argv) return false;
		// S3 by construction: allow rules never cover protected paths.
		if (rule.effect === "allow" && (protectedWrite(s.path, env) || projectFileReview(s.path, env))) return false;
		return rule.pathGlob === undefined || globMatch(rule.pathGlob, s.path);
	}
	const c = s.cmd;
	const strict = rule.effect === "allow";
	if (rule.host !== s.host && (strict || rule.host !== undefined)) return false;
	if (s.host !== undefined) env = REMOTE_ENV;
	if (rule.readonly) return strict && s.host !== undefined && remoteReadonly(c);
	if (strict && (c.dynamic || readTargets(c).includes(null))) return false;
	// Remote commands and remote copies are approved one call at a time.
	if (strict && onceOnly(c, tagsOf(c, env))) return false;
	if (rule.program !== undefined && rule.program !== c.program) return false;
	const pos = positional(c);
	// A "+ref" refspec force-pushes and ":ref" deletes; flag deny lists cannot see either.
	if (strict && refspecPush(c.program, pos)) return false;
	const argv = rule.argv ?? [];
	// Deny/ask over-approximate when an option hides where the subcommand is.
	if (!strict && ambiguousSubcommand(c)) return argv.length === 0 || pos.includes(argv[0]) || pos.includes(DYN);
	if (strict && ambiguousSubcommand(c) && argv.length > 0) return false;
	for (let i = 0; i < argv.length; i++) {
		if (pos[i] === undefined) return false;
		if (pos[i] !== argv[i] && !(pos[i] === DYN && !strict)) return false;
	}
	if (!strict) return true;
	const flags = flagsOf(c);
	if (!rule.extraArgs) {
		if (pos.length !== argv.length) return false;
		const allowed = rule.flags?.allow ?? [];
		if (!flags.every((f) => allowed.includes(f))) return false;
	} else {
		if (rule.flags?.allow && !flags.every((f) => rule.flags?.allow?.includes(f))) return false;
		if (rule.flags?.deny && flags.some((f) => deniedBy(rule.flags?.deny ?? [], f))) return false;
	}
	if (rule.pathGlob !== undefined) {
		if (c.cwd === null || !globMatch(rule.pathGlob, c.cwd)) return false;
		const touched = [...pathArgs(c, env), ...readTargets(c), ...writeTargets(c, env)];
		if (!touched.every((p) => p !== null && globMatch(rule.pathGlob as string, p))) return false;
	}
	if (!rule.net && tagsOf(c, env).has("net")) return false;
	// sudo/doas/su: a saved rule never grants root.
	if (tagsOf(c, env).has("privileged")) return false;
	// S3 by construction: allow rules never cover writes to protected paths.
	if (writeTargets(c, env).some((p) => p !== null && protectedWrite(p, env))) return false;
	return !codeBearingWrite(c, env);
}

function refspecPush(program: string, pos: string[]): boolean {
	return program === "git" && pos.includes("push") && pos.some((p) => p.startsWith("+") || p.startsWith(":"));
}

/** A flag is denied when it turns on a denied option: `-rf` and `--recur` are denied by `-r` and `--recursive`. */
function deniedBy(deny: string[], flag: string): boolean {
	return deny.some((d) => flagHits(flag, d));
}

// ---------------------------------------------------------------------------
// Containment, overlap, conflicts
// ---------------------------------------------------------------------------

function subset<T>(a: T[], b: T[]): boolean {
	return a.every((x) => b.includes(x));
}

/** [[b]] ⊆ [[a]] for allow-rule semantics. Sound: false when not provable. */
export function contains(a: Rule, b: Rule): boolean {
	if (a.effect !== b.effect) return false;
	if (a.host !== b.host) return false;
	if (a.readonly || b.readonly) return !!a.readonly && !!b.readonly && (a.tool === "*" || a.tool === b.tool);
	if (a.tool !== "*" && a.tool !== b.tool) return false;
	// A rule with a program or argv (even `argv: []`) never matches an edit or write.
	if (b.tool !== "bash" && (a.program || a.argv) && !(b.program || b.argv)) return false;
	if (a.program !== undefined && a.program !== b.program) return false;
	const aa = a.argv ?? [];
	const ba = b.argv ?? [];
	if (ba.length < aa.length || !aa.every((x, i) => ba[i] === x)) return false;
	if (!a.extraArgs) {
		if (b.extraArgs || ba.length !== aa.length) return false;
		if (!subset(b.flags?.allow ?? [], a.flags?.allow ?? [])) return false;
	} else if (b.extraArgs) {
		if (a.flags?.allow) {
			if (!b.flags?.allow || !subset(b.flags.allow, a.flags.allow)) return false;
		}
		const aDeny = a.flags?.deny ?? [];
		const bDeny = b.flags?.deny ?? [];
		// Every flag b lets through must get past a's deny list, combined short flags included.
		if (b.flags?.allow) {
			if (b.flags.allow.some((f) => !deniedBy(bDeny, f) && deniedBy(aDeny, f))) return false;
		} else if (!aDeny.every((d) => deniedBy(bDeny, d))) return false;
	} else {
		// b allows exactly its argv plus flags in b.flags.allow.
		const bf = b.flags?.allow ?? [];
		if (a.flags?.allow && !subset(bf, a.flags.allow)) return false;
		if (bf.some((f) => deniedBy(a.flags?.deny ?? [], f))) return false;
	}
	if (a.pathGlob !== undefined && (b.pathGlob === undefined || !globContains(a.pathGlob, b.pathGlob))) return false;
	if (!a.net && b.net) return false;
	return true;
}

/** matches() checks the path of allow rules and of edit/write rules only; a bash deny/ask rule applies in every directory. */
export function ignoresPath(r: Rule): boolean {
	return r.effect !== "allow" && r.tool !== "edit" && r.tool !== "write";
}

/** Could some call match both? Sound over-approximation (true when unsure). */
export function overlaps(a: Rule, b: Rule): boolean {
	if (a.tool !== "*" && b.tool !== "*" && a.tool !== b.tool) return false;
	// A deny/ask rule without a host applies everywhere; otherwise the hosts must agree.
	const anyHost = (r: Rule) => r.effect !== "allow" && r.host === undefined;
	// matches() ignores the host of an edit or write call, so two rules that can both match one never differ by host.
	const files = (r: Rule) => r.tool !== "bash" && !(r.program || r.argv);
	if (a.host !== b.host && !anyHost(a) && !anyHost(b) && !(files(a) && files(b))) return false;
	// A trusted host covers read-only commands only, so it meets a rule only where that rule's command can be read-only.
	const other = a.readonly ? b : b.readonly ? a : undefined;
	if (other) return !!other.readonly || readonlyPossible(other.program, other.argv ?? []);
	if (a.program !== undefined && b.program !== undefined && a.program !== b.program) return false;
	const aa = a.argv ?? [];
	const ba = b.argv ?? [];
	const n = Math.min(aa.length, ba.length);
	for (let i = 0; i < n; i++) if (aa[i] !== ba[i]) return false;
	if (aa.length > ba.length && !b.extraArgs && b.effect === "allow") return false;
	if (ba.length > aa.length && !a.extraArgs && a.effect === "allow") return false;
	if (ignoresPath(a) || ignoresPath(b)) return true;
	if (a.pathGlob !== undefined && b.pathGlob !== undefined && !globOverlaps(a.pathGlob, b.pathGlob)) return false;
	return true;
}

export interface Conflict {
	allow: Rule;
	deny: Rule;
}

/** Pairs of allow and deny/ask rules whose match sets may intersect. */
export function conflicts(rules: Rule[]): Conflict[] {
	const out: Conflict[] = [];
	for (const a of rules) {
		if (a.effect !== "allow") continue;
		for (const d of rules) if (d.effect !== "allow" && overlaps(a, d)) out.push({ allow: a, deny: d });
	}
	return out;
}

/** Human-readable rule, shown in prompts so the user sees what is being saved (S2). */
export function describe(r: Rule): string {
	const head = r.effect === "allow" ? "" : `${r.effect} `;
	if (r.tool === "edit" || r.tool === "write") return `${head}${r.tool} ${r.pathGlob ?? "anywhere"}`;
	if (r.readonly) return `${head}read-only commands on ${r.host}`;
	const parts = [r.program ?? "<any program>", ...(r.argv ?? [])];
	const flags = r.flags?.allow?.length ? ` flags{${r.flags.allow.join(",")}}` : "";
	const deny = r.flags?.deny?.length ? ` not{${r.flags.deny.join(",")}}` : "";
	const extra = r.extraArgs ? " [any args]" : " [no extra args]";
	const where = r.pathGlob && !ignoresPath(r) ? ` in ${r.pathGlob}` : " anywhere";
	const net = r.net ? " +network" : "";
	const on = r.host ? ` on ${r.host}` : "";
	return `${head}${parts.join(" ")}${extra}${flags}${deny}${where}${net}${on}`;
}

/** Path for people: `./src/**` inside the project, `~/x` under home. */
export function tildePath(p: string, env: Env): string {
	if (p === `${env.root}/**`) return "./**";
	if (within(p, env.root)) return p === env.root ? "." : `./${p.slice(env.root.length + 1)}`;
	if (within(p, env.home)) return p === env.home ? "~" : `~/${p.slice(env.home.length + 1)}`;
	return p;
}

/** Deny-list summary: "no force", "no -r", or the first flags. */
function denySummary(deny: string[]): string {
	if (deny.some((f) => f === "--force" || f === "-f" || f === "--force-with-lease")) return "no force";
	if (deny.some((f) => f === "-r" || f === "-R" || f === "--recursive")) return "no -r";
	return `not ${deny.slice(0, 2).join(" ")}${deny.length > 2 ? " …" : ""}`;
}

/** What the rule runs, without where: `pnpm test …`, `git push … (no force)`, `edit ./src/**`. */
export function ruleLabel(r: Rule, env: Env): string {
	const head = r.effect === "allow" ? "" : `${r.effect} `;
	if (r.tool === "edit" || r.tool === "write") return `${head}${r.tool} ${r.pathGlob ? tildePath(r.pathGlob, env) : "anywhere"}`;
	if (r.readonly) return `${head}read-only commands`;
	const words = [r.program ?? "any program", ...(r.argv ?? [])];
	if (!r.extraArgs && r.flags?.allow?.length) words.push(...r.flags.allow);
	if (r.extraArgs) words.push("…");
	const deny = r.flags?.deny?.length ? ` (${denySummary(r.flags.deny)})` : "";
	return `${head}${words.join(" ")}${deny}${r.net ? " +network" : ""}`;
}

/** Where a rule applies: `./**`, `~/other/**`, `anywhere`. */
export function whereLabel(r: Rule, env: Env): string {
	if (r.tool === "edit" || r.tool === "write") return "";
	if (r.host) return `on ${r.host}`;
	return r.pathGlob && !ignoresPath(r) ? tildePath(r.pathGlob, env) : "anywhere";
}

/** Human form of describe(): `git push … (no force) in ./**`. */
export function describeHuman(r: Rule, env: Env): string {
	const where = whereLabel(r, env);
	if (!where) return ruleLabel(r, env);
	return `${ruleLabel(r, env)} ${where === "anywhere" || r.host ? where : `in ${where}`}`;
}

// ---------------------------------------------------------------------------
// Lenient parser
// ---------------------------------------------------------------------------

export interface ParsedRule {
	rule?: Rule;
	warnings: string[];
}

const KNOWN_KEYS = new Set(["effect", "tool", "program", "argv", "subcommand", "extraArgs", "flags", "pathGlob", "path", "net", "host", "readonly", "rule", "text"]);
const HOST_RE = /^([A-Za-z0-9_][\w.-]*@)?(tart:)?[A-Za-z0-9_][\w.-]*$/;
const PROSE_TAIL =
	/\s+(is|are)\s+(fine|ok|okay|allowed|safe|good)\b.*$|\s+(in|for|inside|within)\s+(this|the)\s+(project|repo|repository)\b.*$|\s*[,;]\s*(please|thanks).*$/i;
const ANY_ARGS = /\b(any|all)\s+(args|arguments|flags|options|filter|filters)\b|\bwith\s+any\b/i;

function resolveGlob(g: string, root: string, home: string): string {
	let v = g.trim().replace(/^<root>/, root).replace(/^\$ROOT/, root);
	if (v === "~" || v.startsWith("~/")) v = home + v.slice(1);
	if (!v.startsWith("/")) v = path.posix.join(root, v);
	if (v.endsWith("/")) v += "**";
	return v;
}

/**
 * Accepts `pnpm test`, `git status *`, `edit src/**`, `deny git push`,
 * `Bash(npm run *)`, prose-ish `pnpm test is fine in this project, any filter`,
 * or objects. Never throws; unknown keys and odd forms produce warnings.
 */
export function parseRule(input: unknown, env: Env, defaults: Partial<Rule> = {}): ParsedRule {
	const warnings: string[] = [];
	try {
		if (typeof input === "string") return parseText(input, env, defaults, warnings);
		if (input && typeof input === "object") return parseObject(input as Record<string, unknown>, env, defaults, warnings);
		warnings.push(`ignored rule of type ${typeof input}`);
		return { warnings };
	} catch (e) {
		warnings.push(`could not read rule: ${String(e).slice(0, 100)}`);
		return { warnings };
	}
}

function parseText(raw: string, env: Env, defaults: Partial<Rule>, warnings: string[]): ParsedRule {
	let text = raw.trim();
	if (!text) {
		warnings.push("empty rule");
		return { warnings };
	}
	const trust = text.match(/^trust\s+(\S+)(\s+for\s+read-?only(\s+commands)?)?$/i);
	if (trust) {
		if (HOST_RE.test(trust[1])) return { rule: { effect: "allow", tool: "bash", host: trust[1], readonly: true }, warnings };
		warnings.push(`"${trust[1]}" is not an ssh host name; ignored`);
		return { warnings };
	}
	let effect: Effect = defaults.effect ?? "allow";
	const em = text.match(/^(allow|deny|ask|block|always allow|never)\s*[:\s]\s*/i);
	if (em) {
		const w = em[1].toLowerCase();
		effect = w === "deny" || w === "block" || w === "never" ? "deny" : w === "ask" ? "ask" : "allow";
		text = text.slice(em[0].length);
	}
	const anyArgs = ANY_ARGS.test(text);
	const proseIn = /\b(in|inside|within)\s+(this|the)\s+(project|repo|repository)\b/i.test(text);
	const stripped = text.replace(PROSE_TAIL, "").trim();
	if (stripped !== text) warnings.push(`read prose "${raw}" as "${stripped}"${anyArgs ? " with any args" : ""}`);
	text = stripped;

	// Claude-style Tool(spec)
	const cm = text.match(/^(Bash|Edit|Write)\s*\((.*)\)$/i);
	let tool: ToolName = defaults.tool ?? "bash";
	if (cm) {
		tool = cm[1].toLowerCase() as ToolName;
		text = cm[2].trim();
	}
	const tm = text.match(/^(edit|write|bash|run)\s+(.+)$/i);
	if (!cm && tm && ["edit", "write"].includes(tm[1].toLowerCase())) {
		tool = tm[1].toLowerCase() as ToolName;
		text = tm[2].trim();
	} else if (!cm && tm && ["bash", "run"].includes(tm[1].toLowerCase()) && !/^[*.]+$/.test(tm[2].trim()) && !tm[2].trim().startsWith("-")) {
		// `bash pnpm test` / `run pnpm test` name the tool; `bash *` or `bash -c` name the program.
		text = tm[2].trim();
	}

	if (tool === "edit" || tool === "write") {
		const g = text.replace(/^["'`]|["'`]$/g, "");
		return { rule: { ...defaults, effect, tool, pathGlob: resolveGlob(g, env.root, env.home) }, warnings };
	}

	text = text.replace(/^["'`]|["'`]$/g, "");
	let words = text.split(/\s+/).filter(Boolean);
	let extra = anyArgs;
	if (words.at(-1) === "*" || words.at(-1) === "**" || words.at(-1) === "...") {
		extra = true;
		words = words.slice(0, -1);
	} else if (words.at(-1)?.endsWith("*")) {
		// `npm run test*` would need prefix matching on a word: not in the language.
		warnings.push(`"${words.at(-1)}" is a partial-word wildcard; treated as "${words.at(-1)?.replace(/\*+$/, "")} *"`);
		words[words.length - 1] = (words.at(-1) as string).replace(/\*+$/, "");
		if (!words.at(-1)) words.pop();
		extra = true;
	}
	if (words.length === 0) {
		warnings.push(`rule "${raw}" names no program; ignored`);
		return { warnings };
	}
	if (words.some((w) => /[|&;<>$`]/.test(w))) {
		warnings.push(`rule "${raw}" contains shell operators; only the part before them is used`);
		const cut = words.findIndex((w) => /[|&;<>$`]/.test(w));
		words = words.slice(0, cut);
		if (words.length === 0) return { warnings };
	}
	const [program, ...rest] = words;
	const flagsAllow = rest.filter((w) => w.startsWith("-"));
	const argv = rest.filter((w) => !w.startsWith("-"));
	const rule: Rule = {
		...defaults,
		effect,
		tool: "bash",
		program: path.posix.basename(program),
		argv,
		extraArgs: extra,
	};
	if (flagsAllow.length && !extra) rule.flags = { allow: flagsAllow };
	// A rule for an inherently networked command (git push, curl) means the user allows its network use.
	const probe: SimpleCommand = { program: rule.program as string, argv0: rule.program as string, args: argv, cwd: env.root, redirects: [], dynamic: false, via: [], assigns: [], envSet: [] };
	if (rule.net === undefined && tagsOf(probe, env).has("net")) {
		rule.net = true;
		warnings.push(`"${raw}" implies network access; saved with network allowed`);
	}
	if (proseIn && rule.pathGlob === undefined) rule.pathGlob = `${env.root}/**`;
	return { rule, warnings };
}

function parseObject(o: Record<string, unknown>, env: Env, defaults: Partial<Rule>, warnings: string[]): ParsedRule {
	for (const k of Object.keys(o)) if (!KNOWN_KEYS.has(k)) warnings.push(`unknown key "${k}" ignored`);
	const text = typeof o.rule === "string" ? o.rule : typeof o.text === "string" ? o.text : undefined;
	const base: Partial<Rule> = { ...defaults };
	if (typeof o.effect === "string") {
		const e = o.effect.toLowerCase();
		if (e === "allow" || e === "deny" || e === "ask") base.effect = e;
		else warnings.push(`unknown effect "${o.effect}", using allow`);
	}
	if (typeof o.tool === "string") {
		const t = o.tool.toLowerCase();
		if (t === "bash" || t === "edit" || t === "write" || t === "*") base.tool = t;
		else warnings.push(`unknown tool "${o.tool}", using bash`);
	}
	const glob = typeof o.pathGlob === "string" ? o.pathGlob : typeof o.path === "string" ? o.path : undefined;
	if (glob !== undefined) base.pathGlob = resolveGlob(glob, env.root, env.home);
	if (typeof o.net === "boolean") base.net = o.net;
	if (typeof o.host === "string" && HOST_RE.test(o.host)) base.host = o.host;
	else if (o.host !== undefined) {
		warnings.push(`host "${String(o.host)}" is not an ssh host name; rule ignored`);
		return { warnings };
	}
	if (o.readonly === true) base.readonly = true;
	if (text !== undefined) {
		const r = parseText(text, env, base, warnings);
		return r;
	}
	const rule: Rule = { effect: base.effect ?? "allow", tool: base.tool ?? "bash", ...base } as Rule;
	if (typeof o.program === "string") rule.program = o.program;
	if (Array.isArray(o.argv)) rule.argv = o.argv.filter((x): x is string => typeof x === "string");
	else if (typeof o.argv === "string") rule.argv = o.argv.split(/\s+/).filter(Boolean);
	if (typeof o.subcommand === "string") rule.argv = [o.subcommand, ...(rule.argv ?? []).slice(1)];
	if (typeof o.extraArgs === "boolean") rule.extraArgs = o.extraArgs;
	else if (o.extraArgs !== undefined) warnings.push("extraArgs should be true/false; using false");
	if (o.flags && typeof o.flags === "object") {
		const f = o.flags as Record<string, unknown>;
		const list = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : typeof v === "string" ? v.split(/[\s,]+/).filter(Boolean) : undefined);
		rule.flags = { allow: list(f.allow), deny: list(f.deny) };
		if (!rule.flags.allow) delete rule.flags.allow;
		if (!rule.flags.deny) delete rule.flags.deny;
	} else if (Array.isArray(o.flags)) {
		rule.flags = { allow: (o.flags as unknown[]).filter((x): x is string => typeof x === "string") };
	}
	if (rule.readonly) {
		if (!rule.host || rule.program || rule.argv?.length) {
			warnings.push("readonly needs a host and no program; rule ignored");
			return { warnings };
		}
		return { rule: { effect: rule.effect, tool: "bash", host: rule.host, readonly: true }, warnings };
	}
	if (rule.tool === "bash" && !rule.program) {
		warnings.push("bash rule without program ignored");
		return { warnings };
	}
	return { rule, warnings };
}