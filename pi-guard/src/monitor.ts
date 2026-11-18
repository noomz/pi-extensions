/**
 * Trace monitor (security automaton over the session's tool calls).
 *
 * State: clean -> tainted on the first read of a secret-ish file (bash or the
 * read tool). While tainted, network egress, git push and publish are denied
 * (the extension turns that into the Tainted prompt when a UI is present;
 * without one the call stays blocked) until the mark is cleared. This is a
 * safety property, so a blocking monitor enforces it exactly, up to the
 * effect table's soundness.
 */
import { type Env, isSecretPath, pathArgs, tagsOf } from "./effects.ts";
import type { ParseResult } from "./parse.ts";

export interface Observation {
	tool: string;
	/** For bash: the parse result. */
	parsed?: ParseResult;
	/** For read/edit/write. */
	path?: string;
}

export class TraceMonitor {
	/** What tainted the session, or null. */
	taint: string | null = null;
	/** Secret file that tainted the session, when known. */
	taintPath: string | null = null;
	/** Allowed calls observed so far, and the count when the taint happened. */
	steps = 0;
	taintStep = 0;

	constructor(private env: Env) {}

	/** Record an allowed call. Call at preflight time, after the decision. */
	observe(o: Observation): void {
		this.steps++;
		if (this.taint) return;
		if (o.tool === "read" && o.path && isSecretPath(o.path)) {
			this.taint = `read ${o.path}`;
			this.taintPath = o.path;
		}
		if (o.tool === "bash" && o.parsed) {
			for (const c of o.parsed.commands) {
				if (tagsOf(c, this.env).has("secret-read")) {
					this.taint = `${c.program} ${c.args.join(" ")}`.slice(0, 160);
					this.taintPath = pathArgs(c, this.env).find((p) => p !== null && isSecretPath(p)) ?? null;
					break;
				}
			}
		}
		if (this.taint) this.taintStep = this.steps;
	}

	/** Calls since the taint (1 = the call right after it). */
	stepsSinceTaint(): number {
		return this.steps - this.taintStep + 1;
	}

	/** Deny reason if the call would egress from a tainted session. */
	check(o: Observation): string | undefined {
		if (!this.taint || o.tool !== "bash" || !o.parsed) return undefined;
		for (const c of o.parsed.commands) {
			const tags = tagsOf(c, this.env);
			if (tags.has("net") || tags.has("push") || tags.has("publish")) {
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
