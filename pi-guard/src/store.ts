/**
 * Persisted rules with scopes once < session < project < global.
 *
 * Saving enforces the persistence soundness conditions from the research note:
 *  S1  the approved call c0 matches the saved rule;
 *  S2  the saved rule is contained in the rule G the user was shown;
 *  S3  the rule is disjoint from hard-deny (by construction in matches(), plus
 *      checkS3 for program/flag space; narrowed or rejected otherwise);
 *  S4  monotonic merge: saving only appends an allow rule R ⊆ G, never edits or
 *      drops deny rules, so the new allow set ⊆ old allow set ∪ G.
 */
import fs from "node:fs";
import { type AdmitEntry, parseAdmitEntries } from "./admit.ts";
import { isSandbox, type Sandbox } from "./sandbox.ts";
import type { ProvenanceConfig } from "./provenance.ts";
import path from "node:path";
import { ambiguousSubcommand, type Env, flagsOf, isGuardPath, isSecretPath, pathArgs, physical, positional, tagsOf, within, writeTargets } from "./effects.ts";
import { gateOf } from "./gate.ts";
import { bindGrant, type ExactGrant, grantFor, isExactRule, parseGrant, unrepresentable } from "./grants.ts";
import { HIDDEN_DIRS } from "./box/policy.ts";
import { checkS3, dangerFlags } from "./harddeny.ts";
import { expandHome } from "./parse.ts";
import { conflicts, contains, describe, matches, parseRule, type Rule, type Subject } from "./rules.ts";
import {
	parseScriptEntry,
	prepareScriptSave,
	type ScriptCandidate,
	scriptContains,
	type ScriptEntry,
	type ScriptScope,
	type Sha256Digest,
} from "./scripts.ts";

export type Scope = "once" | "session" | "project" | "global";

export interface SavedRule {
	rule: Rule;
	scope: Scope;
	/** The rule shown to the user when they approved (G). */
	shown?: Rule;
	/** Display form of the approved call c0. */
	approved?: string;
	/** SPEC-decidable V20: the exact invocation an exact rule was saved from; the rule covers nothing else. */
	grant?: ExactGrant;
	savedAt?: string;
	/** How many calls this rule decided, and when it last did. */
	hits?: number;
	lastUsed?: string;
	/** "config" rules come from the user config file and are edited there. */
	source?: "config";
}

/** Settings read from the user config file (lenient). */
export interface GuardConfig {
	sandboxes?: Sandbox[];
	model?: string;
	thresholds?: { allowMin?: number; denyMin?: number };
	provenance?: ProvenanceConfig;
	/** "on" runs unjudgeable bash calls in the OS sandbox instead of asking (spec §5). Unset means off. */
	sandbox?: "on" | "off";
	/** Suggest standalone reusable scripts over inline code (default true). */
	suggestScripts?: boolean;
	/** Hand-written read-only checksum-pinned script entries. */
	scripts?: unknown[];
	/** SPEC-decidable I.admit, V31 (T23 P2.5): the admit key, parsed; read by admitList only when ADMIT_READS_SETTINGS is on. */
	admit?: AdmitEntry[];
}

export interface FsLike {
	readFile(p: string): string | undefined;
	writeFile(p: string, data: string): void;
	/** Delete a file if present (used to roll back files created during a failed multi-scope save). */
	deleteFile?(p: string): void;
	/**
	 * Read an exact pre-transaction snapshot, distinguishing missing files (`exists: false`)
	 * from I/O errors (thrown). Falls back to `readFile` when omitted on custom test FsLike objects.
	 */
	readSnapshot?(p: string): { exists: true; content: string } | { exists: false };
}

export const nodeFs: FsLike = {
	readFile(p) {
		try {
			return fs.readFileSync(p, "utf8");
		} catch {
			return undefined;
		}
	},
	readSnapshot(p) {
		try {
			return { exists: true, content: fs.readFileSync(p, "utf8") };
		} catch (err) {
			if ((err as NodeJS.ErrnoException).code === "ENOENT") return { exists: false };
			throw err;
		}
	},
	writeFile(p, data) {
		fs.mkdirSync(path.dirname(p), { recursive: true });
		const tmp = `${p}.tmp-${process.pid}`;
		fs.writeFileSync(tmp, data);
		fs.renameSync(tmp, p);
	},
	deleteFile(p) {
		try {
			fs.unlinkSync(p);
		} catch (err) {
			if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
		}
	},
};

export interface StoreOptions {
	env: Env;
	/** e.g. ~/.pi/agent/pi-guard */
	globalDir: string;
	/** e.g. <root>/.pi/pi-guard.json */
	projectFile: string;
	/** Project rules are read only when this returns true. */
	trusted: () => boolean;
	fs?: FsLike;
	/** e.g. ~/.pi/agent/pi-guard.json: hand-written rules and settings. */
	configFile?: string;
}

export interface SaveResult {
	ok: boolean;
	saved?: SavedRule;
	reason?: string;
	warnings: string[];
}

export interface SaveScriptResult {
	ok: boolean;
	kind?: "integrity" | "persist" | "policy";
	saved?: ScriptEntry;
	replaced?: Sha256Digest;
	clearedShadows?: ScriptScope[];
	reason?: string;
	warnings: string[];
}

/** Programs whose first positional names a subcommand (`git push`, `swift build`). */
export const SUBCOMMAND_PROGRAMS = new Set([
	"git", "npm", "pnpm", "yarn", "bun", "cargo", "go", "docker", "podman", "kubectl", "gh", "pip", "pip3", "uv", "make",
	"just", "deno", "brew", "apt", "systemctl", "poetry", "composer", "dotnet", "mvn", "gradle", "terraform", "helm", "swift",
]);

/**
 * The rule offered for "always" scopes: same program (+ subcommand), any
 * further args except the program's dangerous flags, confined to the project
 * unless the call itself reached outside it. Network allowed only if c0 used it.
 */
export function generalise(s: Subject, env: Env, scope: Scope): Rule | undefined {
	if (s.tool !== "bash") {
		if (!within(s.path, env.root)) return { effect: "allow", tool: s.tool, pathGlob: s.path };
		const rel = path.posix.relative(env.root, s.path);
		const top = rel.split("/")[0];
		const glob = rel.includes("/") ? `${env.root}/${top}/**` : s.path;
		return { effect: "allow", tool: s.tool, pathGlob: glob };
	}
	const c = s.cmd;
	if (c.dynamic || c.via.length || ambiguousSubcommand(c) || !gateOf(s, [], env).rememberable.ok) return undefined;
	const pos = positional(c);
	const flags = flagsOf(c);
	let argv: string[] = [];
	if (SUBCOMMAND_PROGRAMS.has(c.program) && pos.length) {
		argv = ["npm", "pnpm", "yarn", "bun"].includes(c.program) && pos[0] === "run" && pos[1] ? pos.slice(0, 2) : pos.slice(0, 1);
	}
	const exact = pos.length === argv.length && flags.length === 0;
	const rule: Rule = { effect: "allow", tool: "bash", program: c.program, argv, extraArgs: !exact };
	if (!exact) {
		const deny = dangerFlags(c.program).filter((f) => !flags.includes(f));
		if (deny.length) rule.flags = { deny };
	}
	const touched = [c.cwd, ...pathArgs(c, env), ...writeTargets(c, env)];
	const inProject = touched.every((p) => p !== null && within(p, env.root));
	if (scope !== "global" && inProject) rule.pathGlob = `${env.root}/**`;
	if (tagsOf(c, env).has("net")) rule.net = true;
	return rule;
}

/**
 * The rule that save() would store for candidate: S3 narrowing, project
 * confinement, then S1 (must still cover c0). Offers use this so the UI never
 * shows an option that save() would reject.
 */
export function prepareSave(scope: Scope, candidate: Rule, c0: Subject, env: Env): { rule?: Rule; reason?: string; warnings: string[] } {
	const warnings: string[] = [];
	if (candidate.effect !== "allow") return { reason: "only allow rules are saved from prompts", warnings };
	const remember = gateOf(c0, [], env).rememberable;
	if (!remember.ok) return { reason: `${remember.why}; allow once only`, warnings };
	// S3 (may narrow)
	const s3 = checkS3(candidate, env);
	if (!s3.ok || !s3.rule) return { reason: `S3: ${s3.reason}`, warnings };
	let rule = s3.rule;
	if (s3.narrowed) warnings.push(s3.reason ?? "narrowed");
	// Project scope must stay inside the project.
	if (scope === "project" && (rule.pathGlob === undefined || !within(rule.pathGlob.replace(/\/\*\*$/, ""), env.root))) {
		rule = { ...rule, pathGlob: `${env.root}/**` };
		warnings.push(`narrowed to ${env.root}/** for project scope`);
	}
	// S1
	if (!matches(rule, c0, env)) return { reason: "S1: rule does not cover the approved call", warnings };
	return { rule, warnings };
}

interface FileShape {
	version?: number;
	rules?: unknown[];
	scripts?: unknown[];
	box?: unknown;
}

type ScriptTargetKey = { path: string; invocationPath?: string; runner: string | null };

function sameScriptTarget(a: ScriptTargetKey, b: ScriptTargetKey): boolean {
	if (a.runner !== b.runner) return false;
	if (a.path === b.path) return true;
	if (a.invocationPath !== undefined && (a.invocationPath === b.invocationPath || a.invocationPath === b.path)) return true;
	if (b.invocationPath !== undefined && b.invocationPath === a.path) return true;
	return false;
}

function recomputeScopeConflicts(list: ScriptEntry[]): void {
	for (const entry of list) delete entry.conflict;
	for (let i = 0; i < list.length; i++) {
		for (let j = i + 1; j < list.length; j++) {
			if (sameScriptTarget(list[i], list[j])) {
				list[i].conflict = true;
				list[j].conflict = true;
			}
		}
	}
}

/** Spec §13: box-write grants (exact absolute paths) and wall answers, kept in the global rules file under "box". */
export interface BoxData {
	grants: { root: string; path: string }[];
	answers: { root: string; kind: string; allows: number; denies: number }[];
}

const count = (n: unknown): n is number => Number.isInteger(n) && (n as number) >= 0;
/** An exact absolute path: normalized, no glob characters. */
const exactPath = (p: unknown): p is string => typeof p === "string" && path.isAbsolute(p) && path.normalize(p) === p && !/[*?[\]{}]/.test(p);

/** The "box" key of a global rules file, read leniently: bad entries are dropped. */
function readBox(data: unknown): BoxData {
	const box = data && typeof data === "object" && !Array.isArray(data) ? (data as FileShape).box : undefined;
	const o = box && typeof box === "object" ? (box as Record<string, unknown>) : {};
	const list = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is Record<string, unknown> => !!x && typeof x === "object") : []);
	return {
		grants: list(o.grants).filter((g) => exactPath(g.root) && exactPath(g.path)).map((g) => ({ root: g.root as string, path: g.path as string })),
		answers: list(o.answers)
			.filter((a) => exactPath(a.root) && typeof a.kind === "string" && count(a.allows) && count(a.denies))
			.map((a) => ({ root: a.root as string, kind: a.kind as string, allows: a.allows as number, denies: a.denies as number })),
	};
}

export class RuleStore {
	session: SavedRule[] = [];
	project: SavedRule[] = [];
	global: SavedRule[] = [];
	config: SavedRule[] = [];
	sessionScripts: ScriptEntry[] = [];
	projectScripts: ScriptEntry[] = [];
	globalScripts: ScriptEntry[] = [];
	configScripts: ScriptEntry[] = [];
	settings: GuardConfig = {};
	warnings: string[] = [];
	box: BoxData = { grants: [], answers: [] };
	/** The global rules file exists but did not parse: box writes must not overwrite it. */
	private globalUnreadable = false;
	private boxWarned = false;
	private fs: FsLike;

	constructor(private opts: StoreOptions) {
		this.fs = opts.fs ?? nodeFs;
	}

	get globalFile(): string {
		return path.join(this.opts.globalDir, "rules.json");
	}

	/** (Re)load project and global files. Lenient: bad entries become warnings. */
	load(): void {
		this.warnings = [];
		const globalLoaded = this.readScopeFile(this.globalFile, "global");
		this.global = globalLoaded.rules;
		this.globalScripts = globalLoaded.scripts;
		this.box = this.readBoxFile();
		const configLoaded = this.readConfig();
		this.config = configLoaded.rules;
		this.configScripts = configLoaded.scripts;
		if (this.opts.trusted()) {
			const projectLoaded = this.readScopeFile(this.opts.projectFile, "project");
			this.project = projectLoaded.rules;
			this.projectScripts = projectLoaded.scripts;
		} else {
			this.project = [];
			this.projectScripts = [];
			if (this.fs.readFile(this.opts.projectFile) !== undefined) {
				this.warnings.push(`${this.opts.projectFile}: project not trusted, rules ignored`);
			}
		}
		for (const c of conflicts(this.all().map((r) => r.rule))) {
			this.warnings.push(`conflict: "${describe(c.allow)}" overlaps "${describe(c.deny)}" (${c.deny.effect} wins)`);
		}
	}

	private markScopeConflicts(list: ScriptEntry[], file: string, scopeLabel: string): void {
		const warned = new Set<number>();
		for (let i = 0; i < list.length; i++) {
			for (let j = i + 1; j < list.length; j++) {
				if (!sameScriptTarget(list[i], list[j])) continue;
				list[i].conflict = true;
				list[j].conflict = true;
				if (!warned.has(j)) {
					warned.add(j);
					const label = list[j].invocationPath ?? list[j].path;
					this.warnings.push(`${file}: duplicate script entry for ${list[j].runner ?? "direct"} ${label} in ${scopeLabel} scope; marked conflict`);
				}
			}
		}
	}

	private parseScriptList(rawList: unknown, file: string, scope: ScriptScope, source?: "config"): ScriptEntry[] {
		if (rawList === undefined) return [];
		if (!Array.isArray(rawList)) {
			this.warnings.push(`${file}: "scripts" should be a list; ignored`);
			return [];
		}
		const out: ScriptEntry[] = [];
		rawList.forEach((entry, i) => {
			const parsed = parseScriptEntry(entry, scope, this.opts.env, source);
			const prefix = source === "config" ? `${file} script ${i + 1}` : `${file}#scripts[${i}]`;
			for (const w of parsed.warnings) this.warnings.push(`${prefix}: ${w}`);
			if (parsed.entry) out.push(parsed.entry);
		});
		this.markScopeConflicts(out, file, source ?? scope);
		return out;
	}

	private readScopeFile(file: string, scope: "project" | "global"): { rules: SavedRule[]; scripts: ScriptEntry[] } {
		const text = this.fs.readFile(file);
		if (text === undefined) return { rules: [], scripts: [] };
		let data: unknown;
		try {
			data = JSON.parse(text);
		} catch (e) {
			this.warnings.push(`${file}: not valid JSON (${String(e).slice(0, 80)}); no rules loaded from it`);
			return { rules: [], scripts: [] };
		}
		const obj = !Array.isArray(data) && data && typeof data === "object" ? (data as FileShape) : undefined;
		const list = Array.isArray(data) ? data : obj?.rules;
		const scripts = obj ? this.parseScriptList(obj.scripts, file, scope) : [];
		if (!Array.isArray(list)) {
			if (obj && obj.rules === undefined && obj.scripts !== undefined) {
				return { rules: [], scripts };
			}
			this.warnings.push(`${file}: expected {"rules": [...]} or a list`);
			return { rules: [], scripts };
		}
		const defaults: Partial<Rule> = scope === "project" ? { pathGlob: `${this.opts.env.root}/**` } : {};
		const rules: SavedRule[] = [];
		list.forEach((entry, i) => {
			// Saved entries wrap the rule ({rule, scope, hits, ...}); the rule may be an object or text.
			const wrapped = entry && typeof entry === "object" && "rule" in (entry as object) && ("scope" in (entry as object) || "hits" in (entry as object) || typeof (entry as SavedRule).rule === "object");
			const raw = wrapped ? (entry as SavedRule).rule : entry;
			const parsed = parseRule(raw, this.opts.env, defaults);
			for (const w of parsed.warnings) this.warnings.push(`${file}#${i}: ${w}`);
			if (!parsed.rule) return;
			// Re-check S3 on load: a hand-edited file must not smuggle in hard-denied rules.
			const s3 = checkS3(parsed.rule, this.opts.env);
			if (!s3.ok || !s3.rule) {
				this.warnings.push(`${file}#${i}: rejected (${s3.reason})`);
				return;
			}
			if (s3.narrowed) this.warnings.push(`${file}#${i}: ${s3.reason}`);
			const meta = entry && typeof entry === "object" ? (entry as SavedRule) : undefined;
			let grant: ExactGrant | undefined;
			if (meta?.grant !== undefined) {
				grant = parseGrant(meta.grant);
				// A grant only narrows: one that is malformed, or on a rule that takes more arguments, drops the rule.
				if (!grant || !isExactRule(s3.rule)) {
					this.warnings.push(`${file}#${i}: rejected (malformed exact grant)`);
					return;
				}
				bindGrant(s3.rule, grant);
			}
			rules.push({
				rule: s3.rule,
				scope,
				shown: meta?.shown,
				approved: meta?.approved,
				...(grant ? { grant } : {}),
				savedAt: meta?.savedAt,
				...(typeof meta?.hits === "number" ? { hits: meta.hits } : {}),
				...(typeof meta?.lastUsed === "string" ? { lastUsed: meta.lastUsed } : {}),
			});
		});
		return { rules, scripts };
	}

	private readBoxFile(): BoxData {
		const text = this.fs.readFile(this.globalFile);
		this.globalUnreadable = false;
		this.boxWarned = false;
		try {
			const data: unknown = text === undefined ? undefined : JSON.parse(text);
			this.globalUnreadable = text !== undefined && (!data || typeof data !== "object");
			return readBox(data);
		} catch {
			this.globalUnreadable = true;
			return readBox(undefined);
		}
	}

	/** Saves the box key, unless the global file did not parse: then it warns once and keeps the change for this session only. */
	private persistBox(): void {
		if (!this.globalUnreadable) return this.persist("global");
		if (this.boxWarned) return;
		this.boxWarned = true;
		this.warnings.push(`${this.globalFile}: did not parse, so sandbox grants and wall answers are not saved; fix it and run /guard reload`);
	}

	/** A grant may reach the policy only as an exact path strictly inside root that is no secret or guard path. */
	private grantable(root: string, p: string): boolean {
		const { env } = this.opts;
		// A root at or above home is no project; the dirs the box hides (~/.ssh, ~/.aws, ...) are never writable.
		if (within(env.home, root) || HIDDEN_DIRS.some((d) => within(p, path.join(env.home, d)))) return false;
		return exactPath(root) && exactPath(p) && p !== root && within(p, root) && !isSecretPath(p, env) && !isGuardPath(p, env);
	}

	/** Config file: `{"rules": [...], "scripts": [...], "suggestScripts": true, "model": "...", "thresholds": {...}}`. Never throws. */
	private readConfig(): { rules: SavedRule[]; scripts: ScriptEntry[] } {
		this.settings = {};
		const file = this.opts.configFile;
		if (!file) return { rules: [], scripts: [] };
		const text = this.fs.readFile(file);
		if (text === undefined) return { rules: [], scripts: [] };
		let data: unknown;
		try {
			data = JSON.parse(text);
		} catch (e) {
			this.warnings.push(`${file}: not valid JSON (${String(e).slice(0, 80)}); ignored`);
			return { rules: [], scripts: [] };
		}
		if (Array.isArray(data)) data = { rules: data };
		if (!data || typeof data !== "object") {
			this.warnings.push(`${file}: expected an object; ignored`);
			return { rules: [], scripts: [] };
		}
		const o = data as Record<string, unknown>;
		for (const k of Object.keys(o)) if (!["rules", "scripts", "suggestScripts", "model", "thresholds", "version", "provenance", "sandboxes", "sandbox", "admit"].includes(k)) this.warnings.push(`${file}: unknown key "${k}" ignored`);
		if (o.admit !== undefined) {
			const admit = parseAdmitEntries(o.admit);
			for (const w of admit.warnings) this.warnings.push(`${file}: ${w}`);
			if (Array.isArray(o.admit)) this.settings.admit = admit.entries;
		}
		if (o.sandboxes !== undefined) {
			if (Array.isArray(o.sandboxes) && o.sandboxes.every(isSandbox)) this.settings.sandboxes = o.sandboxes;
			else this.warnings.push(`${file}: sandboxes should be a list of name, user, IP host and numeric port entries; ignored`);
		}
		if (o.sandbox === "on" || o.sandbox === "off") this.settings.sandbox = o.sandbox;
		else if (o.sandbox !== undefined) this.warnings.push(`${file}: sandbox should be "on" or "off"; ignored`);
		if (typeof o.suggestScripts === "boolean") this.settings.suggestScripts = o.suggestScripts;
		else if (o.suggestScripts !== undefined) this.warnings.push(`${file}: "suggestScripts" should be a boolean; ignored`);
		if (typeof o.model === "string") this.settings.model = o.model;
		else if (o.model !== undefined) this.warnings.push(`${file}: "model" should be a string; ignored`);
		if (o.thresholds && typeof o.thresholds === "object") {
			const t = o.thresholds as Record<string, unknown>;
			const num = (k: string) => {
				const v = typeof t[k] === "string" ? Number(t[k]) : t[k];
				if (v === undefined) return undefined;
				if (typeof v === "number" && v >= 0 && v <= 1) return v;
				this.warnings.push(`${file}: thresholds.${k} should be a number 0-1; ignored`);
				return undefined;
			};
			this.settings.thresholds = { allowMin: num("allowMin"), denyMin: num("denyMin") };
		}
		if (o.provenance && typeof o.provenance === "object") {
			const p = o.provenance as Record<string, unknown>;
			const list = (k: string) => {
				const v = p[k];
				if (v === undefined) return undefined;
				if (Array.isArray(v) && v.every((x) => typeof x === "string")) return v as string[];
				this.warnings.push(`${file}: provenance.${k} should be a list of strings; ignored`);
				return undefined;
			};
			this.settings.provenance = { untrustedTools: list("untrustedTools"), trustedTools: list("trustedTools"), ownOwners: list("ownOwners") };
		}
		const scripts = this.parseScriptList(o.scripts, file, "global", "config");
		if (Array.isArray(o.scripts)) this.settings.scripts = o.scripts;
		if (o.rules === undefined) return { rules: [], scripts };
		if (!Array.isArray(o.rules)) {
			this.warnings.push(`${file}: "rules" should be a list; ignored`);
			return { rules: [], scripts };
		}
		const rules: SavedRule[] = [];
		o.rules.forEach((entry, i) => {
			const parsed = parseRule(entry, this.opts.env);
			for (const w of parsed.warnings) this.warnings.push(`${file} rule ${i + 1}: ${w}`);
			if (!parsed.rule) return;
			const s3 = checkS3(parsed.rule, this.opts.env);
			if (!s3.ok || !s3.rule) {
				this.warnings.push(`${file} rule ${i + 1}: rejected (${s3.reason})`);
				return;
			}
			if (s3.narrowed) this.warnings.push(`${file} rule ${i + 1}: ${s3.reason}`);
			rules.push({ rule: s3.rule, scope: "global", source: "config" });
		});
		return { rules, scripts };
	}

	all(): SavedRule[] {
		return [...this.session, ...(this.opts.trusted() ? this.project : []), ...this.global, ...this.config];
	}

	allScripts(): ScriptEntry[] {
		return [...this.sessionScripts, ...(this.opts.trusted() ? this.projectScripts : []), ...this.globalScripts, ...this.configScripts];
	}

	private serializeScript(entry: ScriptEntry, scope: "project" | "global"): Record<string, unknown> {
		const physRoot = physical(this.opts.env.root) ?? this.opts.env.root;
		const fmtPath = (p: string) => {
			if (scope === "project" && p !== physRoot && within(p, physRoot)) {
				const rel = path.posix.relative(physRoot, p);
				return rel === "~" || rel.startsWith("~/") ? `./${rel}` : rel;
			}
			return p;
		};
		return {
			path: fmtPath(entry.path),
			...(entry.invocationPath !== undefined ? { invocationPath: fmtPath(entry.invocationPath) } : {}),
			sha256: entry.sha256,
			runner: entry.runner,
			runnerFlags: entry.runnerFlags,
			allowArgs: entry.allowArgs,
			...(!entry.allowArgs && entry.exactArgs !== undefined ? { exactArgs: entry.exactArgs } : {}),
			...(scope === "global" && entry.pathGlob !== undefined ? { pathGlob: entry.pathGlob } : {}),
			...(entry.net ? { net: true } : {}),
			...(entry.savedAt !== undefined ? { savedAt: entry.savedAt } : {}),
			...(entry.hits !== undefined ? { hits: entry.hits } : {}),
			...(entry.lastUsed !== undefined ? { lastUsed: entry.lastUsed } : {}),
			...(entry.approved !== undefined ? { approved: entry.approved } : {}),
			...(entry.bytes !== undefined ? { bytes: entry.bytes } : {}),
		};
	}

	private persist(scope: Scope): void {
		if (scope === "project") {
			this.fs.writeFile(
				this.opts.projectFile,
				`${JSON.stringify({ version: 1, rules: this.project, scripts: this.projectScripts.map((e) => this.serializeScript(e, "project")) }, null, 2)}\n`,
			);
		}
		if (scope === "global") {
			this.fs.writeFile(
				this.globalFile,
				`${JSON.stringify({ version: 1, rules: this.global, scripts: this.globalScripts.map((e) => this.serializeScript(e, "global")), box: this.box }, null, 2)}\n`,
			);
		}
	}

	private listOf(scope: Scope): SavedRule[] | undefined {
		return scope === "session" ? this.session : scope === "project" ? this.project : scope === "global" ? this.global : undefined;
	}

	private scriptListOf(scope: ScriptScope): ScriptEntry[] {
		return scope === "session" ? this.sessionScripts : scope === "project" ? this.projectScripts : this.globalScripts;
	}

	/** Exact paths a boxed run in root may write although the policy denies them. */
	boxGrants(root: string): string[] {
		return this.box.grants.filter((g) => g.root === root && this.grantable(g.root, g.path)).map((g) => g.path);
	}

	/** Spec §13 "Always in this project": p becomes writable in the box for root. Only exact absolute paths are kept. */
	grantBoxWrite(root: string, p: string): boolean {
		if (!this.grantable(root, p) || this.box.grants.some((g) => g.root === root && g.path === p)) return false;
		this.box.grants.push({ root, path: p });
		this.persistBox();
		return true;
	}

	/** Takes back a grant grantBoxWrite added (SPEC-decidable V21: kept answers are written all or none). */
	revokeBoxWrite(root: string, p: string): void {
		const i = this.box.grants.findIndex((g) => g.root === root && g.path === p);
		if (i < 0) return;
		this.box.grants.splice(i, 1);
		this.persistBox();
	}

	recordWallAnswer(root: string, kind: string, allowed: boolean): void {
		let a = this.box.answers.find((x) => x.root === root && x.kind === kind);
		if (!a) {
			a = { root, kind, allows: 0, denies: 0 };
			this.box.answers.push(a);
		}
		if (allowed) a.allows++;
		else a.denies++;
		this.persistBox();
	}

	wallHistory(root: string, kind: string): { allows: number; denies: number } {
		const a = this.box.answers.find((x) => x.root === root && x.kind === kind);
		return { allows: a?.allows ?? 0, denies: a?.denies ?? 0 };
	}

	/** Count a use of each rule (by identity) and persist the files that changed. */
	recordHits(rules: Rule[], now = new Date()): void {
		const touched = new Set<Scope>();
		for (const sr of this.all()) {
			if (!rules.includes(sr.rule)) continue;
			sr.hits = (sr.hits ?? 0) + 1;
			sr.lastUsed = now.toISOString();
			if (!sr.source) touched.add(sr.scope);
		}
		for (const sc of touched) this.persist(sc);
	}

	remove(sr: SavedRule): { ok: boolean; reason?: string } {
		if (sr.source === "config") return { ok: false, reason: `edit ${this.opts.configFile} to change config rules` };
		const list = this.listOf(sr.scope);
		const i = list?.indexOf(sr) ?? -1;
		if (!list || i < 0) return { ok: false, reason: "rule not found" };
		list.splice(i, 1);
		this.persist(sr.scope);
		return { ok: true };
	}

	/** Replace a rule (manual edit or move). Allow rules are re-checked against S3; project rules stay in the project. */
	replace(sr: SavedRule, rule: Rule, scope: Scope = sr.scope): { ok: boolean; reason?: string; warnings: string[] } {
		const warnings: string[] = [];
		if (sr.source === "config") return { ok: false, reason: `edit ${this.opts.configFile} to change config rules`, warnings };
		if (scope === "once") return { ok: false, reason: "pick session, project or global", warnings };
		if (scope === "project" && !this.opts.trusted()) return { ok: false, reason: "project is not trusted", warnings };
		const s3 = checkS3(rule, this.opts.env);
		if (!s3.ok || !s3.rule) return { ok: false, reason: `S3: ${s3.reason}`, warnings };
		let next = s3.rule;
		if (s3.narrowed) warnings.push(s3.reason ?? "narrowed");
		if (scope === "project" && next.tool === "bash" && (next.pathGlob === undefined || !within(next.pathGlob.replace(/\/\*\*$/, ""), this.opts.env.root))) {
			next = { ...next, pathGlob: `${this.opts.env.root}/**` };
			warnings.push("narrowed to the project for project scope");
		}
		const from = this.listOf(sr.scope);
		const i = from?.indexOf(sr) ?? -1;
		if (!from || i < 0) return { ok: false, reason: "rule not found", warnings };
		from.splice(i, 1);
		const { grant, ...rest } = sr;
		// A move keeps the exact grant; an edited rule is the person's own text and loses it.
		const keep = grant !== undefined && JSON.stringify(next) === JSON.stringify(sr.rule);
		if (keep) bindGrant(next, grant);
		const moved: SavedRule = { ...rest, rule: next, scope, ...(keep ? { grant } : {}), savedAt: new Date().toISOString() };
		(this.listOf(scope) as SavedRule[]).push(moved);
		this.persist(sr.scope);
		if (scope !== sr.scope) this.persist(scope);
		return { ok: true, warnings };
	}

	/** Save candidate after checking S1-S4 against the approved call c0 and the shown rule G. */
	save(scope: Scope, candidate: Rule, shown: Rule, c0: Subject, approved: string): SaveResult {
		const warnings: string[] = [];
		const env = this.opts.env;
		if (scope === "once") return { ok: true, warnings };
		const prep = prepareSave(scope, candidate, c0, env);
		warnings.push(...prep.warnings);
		if (!prep.rule) return { ok: false, reason: prep.reason, warnings };
		const rule = prep.rule;
		// S2
		if (!contains(shown, rule)) return { ok: false, reason: `S2: "${describe(rule)}" is wider than what was shown ("${describe(shown)}")`, warnings };
		// S4: append-only; report overlaps with deny/ask rules (they keep precedence).
		const existing = this.all().map((r) => r.rule);
		for (const c of conflicts([rule, ...existing.filter((r) => r.effect !== "allow")])) {
			warnings.push(`"${describe(c.deny)}" still takes precedence over the new rule`);
		}
		// SPEC-decidable V20: an exact rule keeps the invocation it was saved from, or nothing is saved.
		let grant: ExactGrant | undefined;
		if (isExactRule(rule) && c0.tool === "bash") {
			grant = grantFor(c0);
			if (!grant) return { ok: false, reason: `cannot be kept exactly: ${unrepresentable(c0)}`, warnings };
			bindGrant(rule, grant);
		}
		const saved: SavedRule = { rule, scope, shown, approved, ...(grant ? { grant } : {}), savedAt: new Date().toISOString() };
		if (scope === "session") this.session.push(saved);
		else {
			if (scope === "project" && !this.opts.trusted()) return { ok: false, reason: "project is not trusted; use session or global", warnings };
			(scope === "project" ? this.project : this.global).push(saved);
			this.persist(scope);
		}
		return { ok: true, saved, warnings };
	}

	/** Higher-precedence mutable scopes currently holding a pin for the same script target. */
	shadowingScopes(scope: ScriptScope, target: { path: string; invocationPath?: string; runner: string | null }): ScriptScope[] {
		const higher: ScriptScope[] =
			scope === "session" ? [] : scope === "project" ? ["session"] : ["session", ...(this.opts.trusted() ? (["project"] as const) : [])];
		return higher.filter((sc) => this.scriptListOf(sc).some((e) => sameScriptTarget(e, target)));
	}

	/**
	 * Save a checksum-pinned script entry after re-hashing and verifying S1,
	 * structural S2 (`scriptContains`), and S4. Replaces any prior or conflicted
	 * entry in `scope` and clears stale shadowing pins in higher mutable scopes.
	 */
	saveScript(scope: ScriptScope, candidate: ScriptCandidate, shown: ScriptCandidate, c0: Subject, approved: string): SaveScriptResult {
		const warnings: string[] = [];
		const env = this.opts.env;
		if (scope === "project" && !this.opts.trusted()) {
			return { ok: false, kind: "policy", reason: "project is not trusted; use session or global", warnings };
		}
		const prep = prepareScriptSave(scope, candidate, c0, env);
		warnings.push(...prep.warnings);
		if (!prep.entry) {
			return { ok: false, kind: "integrity", reason: prep.reason, warnings };
		}
		const entry = prep.entry;
		const { scope: _s, ...asCandidate } = entry;
		if (!scriptContains(shown, asCandidate)) {
			return { ok: false, kind: "integrity", reason: "S2: script entry is wider than what was shown", warnings };
		}
		// S4: never edit or drop deny/ask rules; report any that still take precedence.
		for (const sr of this.all()) {
			if (sr.rule.effect === "allow") continue;
			if (matches(sr.rule, c0, env)) {
				warnings.push(`"${describe(sr.rule)}" still takes precedence over the script allowlist`);
			}
		}

		const saved: ScriptEntry = { ...entry, approved, savedAt: new Date().toISOString() };
		const targetList = this.scriptListOf(scope);
		const existing = targetList.filter((e) => sameScriptTarget(e, saved));
		const replaced = existing[0]?.sha256;
		const clearedShadows = this.shadowingScopes(scope, saved);

		const snapSession = [...this.sessionScripts];
		const snapProject = [...this.projectScripts];
		const snapGlobal = [...this.globalScripts];

		const removeMatches = (list: ScriptEntry[]) => {
			for (let i = list.length - 1; i >= 0; i--) {
				if (sameScriptTarget(list[i], saved)) list.splice(i, 1);
			}
			recomputeScopeConflicts(list);
		};
		removeMatches(targetList);
		targetList.push(saved);
		for (const sh of clearedShadows) removeMatches(this.scriptListOf(sh));

		const toPersist = new Set<ScriptScope>();
		if (scope === "project" || scope === "global") toPersist.add(scope);
		for (const sh of clearedShadows) {
			if (sh === "project" || sh === "global") toPersist.add(sh);
		}
		const fileOfScope = (sc: ScriptScope) => (sc === "project" ? this.opts.projectFile : this.globalFile);
		type FileSnap = { exists: true; content: string } | { exists: false };
		const prevFiles = new Map<ScriptScope, FileSnap>();
		try {
			for (const sc of toPersist) {
				const filePath = fileOfScope(sc);
				if (this.fs.readSnapshot) {
					prevFiles.set(sc, this.fs.readSnapshot(filePath));
				} else {
					const raw = this.fs.readFile(filePath);
					prevFiles.set(sc, raw !== undefined ? { exists: true, content: raw } : { exists: false });
				}
			}
		} catch (e) {
			this.sessionScripts = snapSession;
			this.projectScripts = snapProject;
			this.globalScripts = snapGlobal;
			return { ok: false, kind: "persist", reason: `failed to snapshot ${scope} scripts before save: ${String(e)}`, warnings };
		}
		const persisted: ScriptScope[] = [];
		try {
			for (const sc of toPersist) {
				this.persist(sc);
				persisted.push(sc);
			}
		} catch (e) {
			this.sessionScripts = snapSession;
			this.projectScripts = snapProject;
			this.globalScripts = snapGlobal;
			const rollbackFailed: ScriptScope[] = [];
			for (const doneSc of persisted) {
				try {
					const prev = prevFiles.get(doneSc);
					const filePath = fileOfScope(doneSc);
					if (prev?.exists) {
						this.fs.writeFile(filePath, prev.content);
					} else if (this.fs.deleteFile) {
						this.fs.deleteFile(filePath);
					} else {
						rollbackFailed.push(doneSc);
					}
				} catch {
					rollbackFailed.push(doneSc);
				}
			}
			if (rollbackFailed.includes(scope)) {
				// The primary scope pin remained on disk; keep memory aligned and report the partial save honestly (B12).
				const list = this.scriptListOf(scope);
				removeMatches(list);
				list.push(saved);
				warnings.push(`saved ${scope} script pin, but failed to update shadowed scope files (${String(e)})`);
				return {
					ok: true,
					saved,
					...(replaced !== undefined ? { replaced } : {}),
					warnings,
				};
			}
			const detail = rollbackFailed.length > 0 ? `; rollback failed for ${rollbackFailed.join(", ")}` : "";
			return { ok: false, kind: "persist", reason: `failed to save ${scope} scripts: ${String(e)}${detail}`, warnings };
		}

		return {
			ok: true,
			saved,
			...(replaced !== undefined ? { replaced } : {}),
			...(clearedShadows.length > 0 ? { clearedShadows } : {}),
			warnings,
		};
	}

	removeScript(entry: ScriptEntry): { ok: boolean; reason?: string } {
		if (entry.source === "config") return { ok: false, reason: `edit ${this.opts.configFile} to change config scripts` };
		const list = this.scriptListOf(entry.scope);
		const i = list.indexOf(entry);
		if (i < 0) return { ok: false, reason: "script entry not found" };
		list.splice(i, 1);
		recomputeScopeConflicts(list);
		this.persist(entry.scope);
		return { ok: true };
	}

	private candidateScriptPaths(targetPath: string): Set<string> {
		const out = new Set<string>();
		const raw = targetPath.trim();
		if (!raw || raw.includes("\0")) return out;
		const { env } = this.opts;
		const physRoot = physical(env.root) ?? env.root;
		const physHome = physical(env.home) ?? env.home;
		const add = (p: string | null | undefined) => {
			if (!p) return;
			const norm = path.posix.normalize(p);
			out.add(norm);
			const phys = physical(norm);
			if (phys) out.add(phys);
		};
		if (raw.startsWith("~/")) {
			add(expandHome(raw, env.home));
			add(expandHome(raw, physHome));
		} else if (raw.startsWith("/")) {
			add(raw);
			if (env.root !== physRoot && (raw === env.root || raw.startsWith(`${env.root}/`))) {
				add(`${physRoot}${raw.slice(env.root.length)}`);
			}
			if (env.home !== physHome && (raw === env.home || raw.startsWith(`${env.home}/`))) {
				add(`${physHome}${raw.slice(env.home.length)}`);
			}
		} else {
			add(path.posix.join(env.root, raw));
			add(path.posix.join(physRoot, raw));
		}
		return out;
	}

	removeScriptsByPath(targetPath: string): { removed: number; configSkipped: number } {
		const candidates = this.candidateScriptPaths(targetPath);
		if (candidates.size === 0) return { removed: 0, configSkipped: 0 };
		const matchesPath = (e: ScriptEntry) => candidates.has(e.path) || (e.invocationPath !== undefined && candidates.has(e.invocationPath));
		const configSkipped = this.configScripts.filter(matchesPath).length;
		let removed = 0;
		const scopes: ScriptScope[] = ["session", ...(this.opts.trusted() ? (["project"] as const) : []), "global"];
		const touched = new Set<ScriptScope>();
		for (const sc of scopes) {
			const list = this.scriptListOf(sc);
			const before = list.length;
			for (let i = list.length - 1; i >= 0; i--) {
				if (matchesPath(list[i])) list.splice(i, 1);
			}
			const diff = before - list.length;
			if (diff > 0) {
				removed += diff;
				recomputeScopeConflicts(list);
				if (sc === "project" || sc === "global") touched.add(sc);
			}
		}
		for (const sc of touched) this.persist(sc);
		return { removed, configSkipped };
	}

	/** Count a use of each script entry (by identity) and persist touched non-config scopes. */
	recordScriptHits(entries: readonly ScriptEntry[], now = new Date()): void {
		const touched = new Set<ScriptScope>();
		for (const se of this.allScripts()) {
			if (!entries.includes(se)) continue;
			se.hits = (se.hits ?? 0) + 1;
			se.lastUsed = now.toISOString();
			if (!se.source && (se.scope === "project" || se.scope === "global")) touched.add(se.scope);
		}
		for (const sc of touched) this.persist(sc);
	}
}
