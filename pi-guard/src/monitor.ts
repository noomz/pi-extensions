/**
 * Trace monitor (security automaton over the session's tool calls).
 *
 * State: clean -> tainted on the first read of a secret-ish file (bash or the
 * read tool). While tainted, network egress, git push and publish are denied
 * (the extension turns that into the Tainted prompt when a UI is present;
 * without one the call stays blocked) until the mark is cleared, except
 * ssh/scp/rsync to a host the user allowed for the session. This is a
 * safety property, so a blocking monitor enforces it exactly, up to the
 * effect table's soundness.
 */
import fs from "node:fs";
import { credentialThroughParent, dataWrites, egressHost, type Env, isSecretPath, mayWriteScratch, missingDirs, physical, positional, pathArgs, scratchPlace, scratchWord, tagsOf, underScratch, worktreesOf } from "./effects.ts";
import { type ParseResult, parseCommand, resolveToolPath, type SimpleCommand } from "./parse.ts";
import { tokens } from "./provenance.ts";
import { READER_TOOLS } from "./readers.ts";

/** Caps on the provenance word sets, so a long session stays cheap. */
const MAX_KNOWN = 200_000;
const MAX_UNTRUSTED = 50_000;

export interface Observation {
	tool: string;
	/** For bash: the parse result. */
	parsed?: ParseResult;
	/** For read/edit/write, and the root or a result path of grep, find and ls. */
	path?: string;
}

/** What a gated call touches, from its tool input. */
export function observationOf(tool: string, input: Record<string, unknown>, cwd: string, env: Env): Observation {
	if (tool === "bash") return { tool, parsed: parseCommand(String(input.command ?? ""), cwd, env) };
	return { tool, path: typeof input.path === "string" ? (resolveToolPath(input.path, cwd, env.home) ?? undefined) : undefined };
}

/** What a file is now (inode, mtime, size), or undefined when it does not exist. */
function stampOf(real: string): string | undefined {
	const st = fs.lstatSync(real, { throwIfNoEntry: false });
	return st ? `${st.ino}:${st.mtimeMs}:${st.size}` : undefined;
}

/** Gemini review G12: names fold on macOS, whose file system opens .ENV as .env, as the reader filter's do. */
const foldCase = process.platform === "darwin";

function secretTarget(p: string | null, env: Env): string | null {
	if (!p || !p.startsWith("/")) return null;
	if (isSecretPath(p, env, foldCase)) return p;
	const real = physical(p);
	return real && isSecretPath(real, env, foldCase) ? real : null;
}

function egresses(c: SimpleCommand, env: Env): boolean {
	const tags = tagsOf(c, env);
	return tags.has("net") || tags.has("push") || tags.has("publish");
}

export class TraceMonitor {
	/** What tainted the session, or null. */
	taint: string | null = null;
	/** Secret file that tainted the session, when known. */
	taintPath: string | null = null;
	/** Allowed calls observed so far, and the count when the taint happened. */
	steps = 0;
	taintStep = 0;
	/** Secret reads observed so far, counted also while the session is tainted (SPEC-decidable V21). */
	secretReads = 0;

	/** First third-party source the session read, or null. */
	untrusted: { source: string; step: number } | null = null;
	/** Words seen in the user's messages or the agent's own tool arguments. */
	private known = new Set<string>();
	/** Words that first appeared in third-party text, with that source. */
	private fromUntrusted = new Map<string, string>();

	/** Hosts the user let this tainted session send data to. */
	private egress = new Set<string>();

	/** By toolCallId until its result arrives: the scratch places an allowed call may write, as they were before it ran. */
	private pending = new Map<string, { cardFree: boolean; before: Map<string, string | undefined> }>();

	constructor(private env: Env) {}

	get mayUseFolderTrust(): boolean {
		return this.taint === null && this.untrusted === null;
	}

	fileTrustEnv(env: Env): Env {
		return this.mayUseFolderTrust ? env : { ...env, fileTrustDisabled: true, trustedDirs: undefined };
	}

	allowEgress(host: string): void {
		this.egress.add(host);
	}

	/** The single host every egressing command in the call goes to, if the call has one; offered on the card. */
	egressHostOf(parsed: ParseResult | undefined): string | undefined {
		const hosts = new Set<string | undefined>();
		for (const c of parsed?.commands ?? []) if (egresses(c, this.env)) hosts.add(egressHost(c));
		return hosts.size === 1 ? [...hosts][0] : undefined;
	}

	/** Text the user or the agent wrote (messages, tool arguments): its words are not third-party. */
	noteKnown(text: string): void {
		for (const w of tokens(text)) if (this.known.size < MAX_KNOWN) this.known.add(w);
	}

	/** Third-party text read by a call that ran. */
	noteUntrusted(source: string, text: string): void {
		if (!this.untrusted) this.untrusted = { source, step: this.steps };
		for (const w of tokens(text)) {
			if (this.known.has(w) || this.fromUntrusted.has(w)) continue;
			if (this.fromUntrusted.size >= MAX_UNTRUSTED) break;
			this.fromUntrusted.set(w, source);
		}
	}

	/** The first argument that came from third-party text, with its source. */
	cameFrom(args: string[]): { arg: string; source: string } | undefined {
		for (const a of args) {
			const source = this.fromUntrusted.get(a);
			if (source) return { arg: a, source };
		}
		return undefined;
	}

	/** The user vouched for this argument: stop tracing it. */
	vouch(arg: string): void {
		this.fromUntrusted.delete(arg);
		this.known.add(arg);
	}

	/**
	 * Record an allowed call. Call at preflight time, after the decision. step false: a path from the result of a call
	 * already recorded (a grep line), so the call is not counted twice.
	 */
	observe(o: Observation, step = true): void {
		if (step) this.steps++;
		let seen: { taint: string; path: string } | undefined;
		if ((o.tool === "read" || READER_TOOLS.has(o.tool)) && o.path) {
			const secret = secretTarget(o.path, this.env);
			if (secret) seen = { taint: `${o.tool} ${secret}`, path: secret };
		}
		if (!seen && o.tool === "bash" && o.parsed) {
			for (const c of o.parsed.commands) {
				const secret = [...pathArgs(c, this.env), ...c.redirects.map(r => r.target)].map(p => secretTarget(p, this.env)).find(Boolean) ?? credentialThroughParent(c, this.env);
				if (secret) {
					seen = { taint: `${c.program} ${c.args.join(" ")}`.slice(0, 160), path: secret };
					break;
				}
			}
		}
		if (!seen) return;
		// Counted while tainted too: a clear the person gave before this read must not erase it (clearIfNoReadSince).
		this.secretReads++;
		if (this.taint) return;
		this.taint = seen.taint;
		this.taintPath = seen.path;
		this.taintStep = this.steps;
	}

	/**
	 * SPEC-decidable V21: a taint clear the person gave on a card applies only to the history they reviewed. mark is
	 * secretReads when the card was shown; a secret read since then keeps the taint. True when the taint was cleared.
	 */
	clearIfNoReadSince(mark: number): boolean {
		if (this.secretReads !== mark) return false;
		this.reset();
		return true;
	}

	/** The scratch places a call writes, as real paths: the dirs a write tool makes, then the files. */
	private scratchTargets(o: Observation): string[] {
		const real = o.tool === "write" && o.path ? scratchPlace(o.path, this.env) : undefined;
		const dirs = real === undefined ? [] : missingDirs(real).filter((d) => scratchPlace(d, this.env) !== undefined);
		const files = o.tool === "bash" ? (o.parsed?.commands ?? []).flatMap((c) => dataWrites(c, this.env)) : (o.tool === "write" || o.tool === "edit") && o.path ? [o.path] : [];
		return [...dirs, ...files.map((p) => scratchPlace(p, this.env)).filter((p): p is string => p !== undefined)];
	}

	/** An allowed call may have written under scratch, by any writer or stage: from then on scratch is tainted (see runsWritten). */
	private noteTaint(o: Observation): void {
		const cmds = o.parsed?.ok ? o.parsed.commands : undefined;
		const file = (o.tool === "write" || o.tool === "edit") && !!o.path && (scratchWord(o.path, this.env) || underScratch(o.path, this.env));
		if (o.tool === "bash" ? !cmds || cmds.some((c) => mayWriteScratch(c, this.env)) : file) this.env.scratchTainted = true;
	}

	/** A gated call was allowed (cardFree: no card and no saved rule let it through): note what its scratch targets are now. */
	noteAllowed(id: string, o: Observation, cardFree: boolean): void {
		this.noteTaint(o);
		const targets = this.scratchTargets(o);
		if (targets.length > 0) this.pending.set(id, { cardFree, before: new Map(targets.map((t) => [t, stampOf(t)])) });
	}

	/**
	 * A gated call finished, failed or not (a write lands before a later command fails). Remember each scratch place it
	 * made, or changed with no card, so the session may write there with no card and running it asks. A call with no
	 * allow note (a resumed session) counts every target that exists.
	 */
	noteWrote(id: string, o: Observation): void {
		this.noteTaint(o);
		// T22: a held Boundary (Seatbelt) is never widened by a worktree made since session start.
		if (!this.env.boundaryFolders && o.parsed?.commands.some((c) => c.program === "git" && positional(c)[0] === "worktree")) this.env.worktrees = worktreesOf(this.env.root);
		const p = this.pending.get(id);
		this.pending.delete(id);
		for (const t of p ? p.before.keys() : this.scratchTargets(o)) {
			const now = stampOf(t);
			const before = p?.before.get(t);
			if (now === undefined || (p && before !== undefined && !(p.cardFree && now !== before))) continue;
			this.env.written?.add(t);
			this.env.scratchTainted = true;
		}
	}

	/** Calls since the taint (1 = the call right after it). */
	stepsSinceTaint(): number {
		return this.steps - this.taintStep + 1;
	}

	/** Deny reason if the call would egress from a tainted session. */
	check(o: Observation): string | undefined {
		if (!this.taint || o.tool !== "bash" || !o.parsed) return undefined;
		for (const c of o.parsed.commands) {
			if (egresses(c, this.env)) {
				const host = egressHost(c);
				if (host !== undefined && this.egress.has(host)) continue;
				return `session read a secret (${this.taint}); network egress by ${c.program} is blocked for this session`;
			}
		}
		// UNKNOWN calls might egress too; the decision pipeline already asks for them.
		return undefined;
	}

	reset(): void {
		this.taint = null;
		this.taintPath = null;
	}
}
