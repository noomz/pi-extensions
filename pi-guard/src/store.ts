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
import { isSandbox, type Sandbox } from "./sandbox.ts";
import type { ProvenanceConfig } from "./provenance.ts";
import path from "node:path";
import { ambiguousSubcommand, type Env, flagsOf, isGuardPath, isSecretPath, pathArgs, positional, tagsOf, within, writeTargets } from "./effects.ts";
import { gateOf } from "./gate.ts";
import { HIDDEN_DIRS } from "./box/policy.ts";
import { checkS3, dangerFlags } from "./harddeny.ts";
import { conflicts, contains, describe, matches, parseRule, type Rule, type Subject } from "./rules.ts";

export type Scope = "once" | "session" | "project" | "global";

export interface SavedRule {
	rule: Rule;
	scope: Scope;
	/** The rule shown to the user when they approved (G). */
	shown?: Rule;
	/** Display form of the approved call c0. */
	approved?: string;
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
}

export interface FsLike {
	readFile(p: string): string | undefined;
	writeFile(p: string, data: string): void;
}

export const nodeFs: FsLike = {
	readFile(p) {
		try {
			return fs.readFileSync(p, "utf8");
		} catch {
			return undefined;
		}
	},
	writeFile(p, data) {
		fs.mkdirSync(path.dirname(p), { recursive: true });
		const tmp = `${p}.tmp-${process.pid}`;
		fs.writeFileSync(tmp, data);
		fs.renameSync(tmp, p);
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
	box?: unknown;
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
		this.global = this.readFile(this.globalFile, "global");
		this.box = this.readBoxFile();
		this.config = this.readConfig();
		this.project = this.opts.trusted() ? this.readFile(this.opts.projectFile, "project") : [];
		if (!this.opts.trusted() && this.fs.readFile(this.opts.projectFile) !== undefined) {
			this.warnings.push(`${this.opts.projectFile}: project not trusted, rules ignored`);
		}
		for (const c of conflicts(this.all().map((r) => r.rule))) {
			this.warnings.push(`conflict: "${describe(c.allow)}" overlaps "${describe(c.deny)}" (${c.deny.effect} wins)`);
		}
	}

	private readFile(file: string, scope: Scope): SavedRule[] {
		const text = this.fs.readFile(file);
		if (text === undefined) return [];
		let data: unknown;
		try {
			data = JSON.parse(text);
		} catch (e) {
			this.warnings.push(`${file}: not valid JSON (${String(e).slice(0, 80)}); no rules loaded from it`);
			return [];
		}
		const list = Array.isArray(data) ? data : (data as FileShape)?.rules;
		if (!Array.isArray(list)) {
			this.warnings.push(`${file}: expected {"rules": [...]} or a list`);
			return [];
		}
		const defaults: Partial<Rule> = scope === "project" ? { pathGlob: `${this.opts.env.root}/**` } : {};
		const out: SavedRule[] = [];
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
			out.push({
				rule: s3.rule,
				scope,
				shown: meta?.shown,
				approved: meta?.approved,
				savedAt: meta?.savedAt,
				...(typeof meta?.hits === "number" ? { hits: meta.hits } : {}),
				...(typeof meta?.lastUsed === "string" ? { lastUsed: meta.lastUsed } : {}),
			});
		});
		return out;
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

	/** Config file: `{"rules": [...], "model": "...", "thresholds": {...}}`. Never throws. */
	private readConfig(): SavedRule[] {
		this.settings = {};
		const file = this.opts.configFile;
		if (!file) return [];
		const text = this.fs.readFile(file);
		if (text === undefined) return [];
		let data: unknown;
		try {
			data = JSON.parse(text);
		} catch (e) {
			this.warnings.push(`${file}: not valid JSON (${String(e).slice(0, 80)}); ignored`);
			return [];
		}
		if (Array.isArray(data)) data = { rules: data };
		if (!data || typeof data !== "object") {
			this.warnings.push(`${file}: expected an object; ignored`);
			return [];
		}
		const o = data as Record<string, unknown>;
		for (const k of Object.keys(o)) if (!["rules", "model", "thresholds", "version", "provenance", "sandboxes", "sandbox"].includes(k)) this.warnings.push(`${file}: unknown key "${k}" ignored`);
		if (o.sandboxes !== undefined) {
			if (Array.isArray(o.sandboxes) && o.sandboxes.every(isSandbox)) this.settings.sandboxes = o.sandboxes;
			else this.warnings.push(`${file}: sandboxes should be a list of name, user, IP host and numeric port entries; ignored`);
		}
		if (o.sandbox === "on" || o.sandbox === "off") this.settings.sandbox = o.sandbox;
		else if (o.sandbox !== undefined) this.warnings.push(`${file}: sandbox should be "on" or "off"; ignored`);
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
		if (o.rules === undefined) return [];
		if (!Array.isArray(o.rules)) {
			this.warnings.push(`${file}: "rules" should be a list; ignored`);
			return [];
		}
		const out: SavedRule[] = [];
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
			out.push({ rule: s3.rule, scope: "global", source: "config" });
		});
		return out;
	}

	all(): SavedRule[] {
		return [...this.session, ...(this.opts.trusted() ? this.project : []), ...this.global, ...this.config];
	}

	private persist(scope: Scope): void {
		if (scope === "project") this.fs.writeFile(this.opts.projectFile, `${JSON.stringify({ version: 1, rules: this.project }, null, 2)}\n`);
		if (scope === "global") this.fs.writeFile(this.globalFile, `${JSON.stringify({ version: 1, rules: this.global, box: this.box }, null, 2)}\n`);
	}

	private listOf(scope: Scope): SavedRule[] | undefined {
		return scope === "session" ? this.session : scope === "project" ? this.project : scope === "global" ? this.global : undefined;
	}

	/** Exact paths a boxed run in root may write although the policy denies them. */
	boxGrants(root: string): string[] {
		return this.box.grants.filter((g) => g.root === root && this.grantable(g.root, g.path)).map((g) => g.path);
	}

	/** Spec §13 "Always in this project": p becomes writable in the box for root. Only exact absolute paths are kept. */
	grantBoxWrite(root: string, p: string): void {
		if (!this.grantable(root, p) || this.box.grants.some((g) => g.root === root && g.path === p)) return;
		this.box.grants.push({ root, path: p });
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
		const moved: SavedRule = { ...sr, rule: next, scope, savedAt: new Date().toISOString() };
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
		const saved: SavedRule = { rule, scope, shown, approved, savedAt: new Date().toISOString() };
		if (scope === "session") this.session.push(saved);
		else {
			if (scope === "project" && !this.opts.trusted()) return { ok: false, reason: "project is not trusted; use session or global", warnings };
			(scope === "project" ? this.project : this.global).push(saved);
			this.persist(scope);
		}
		return { ok: true, saved, warnings };
	}
}
