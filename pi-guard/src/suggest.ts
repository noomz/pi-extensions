/**
 * Reusable-script guidance and inline-code detection (I.suggest).
 */
import type { Prepared } from "./decide.ts";
import { type Env, onlySetsDir, tagsOf } from "./effects.ts";
import { readsScriptFromStdin } from "./parse.ts";
import { extractScript } from "./scripts.ts";

export const COOLDOWN_INLINE_PROMPTS = 3;

export const SCRIPT_GUIDELINE =
	"For non-trivial or reusable inline code (python -c, node -e, bun -e, bash -c, heredocs), prefer saving it to a standalone project script file (e.g. scripts/...) and running that file so pi-guard can allowlist it by SHA-256 checksum and re-ask only if the file changes.";

const UNKNOWN_INLINE_RE = /^heredoc or stdin into |reading script from stdin| -c(:|$)/;

/**
 * True when a prepared bash call executes inline code (interpreter eval flag,
 * heredoc/here-string/stdin script, or non-readonly nested shell `-c`).
 * Returns false for non-bash calls, pure read-only commands, `git -c`, and
 * script-file invocations.
 */
export function isInlineCodeCall(prep: Prepared, env: Env): boolean {
	const parsed = prep.parsed;
	if (!parsed) return false;

	// 2. Interpreter fed code via heredoc / here-string / stdin, or unexpanded shell `-c`.
	if (parsed.unknown.some((u) => UNKNOWN_INLINE_RE.test(u))) return true;
	if (parsed.commands.some((c) => readsScriptFromStdin(c))) return true;

	// 1. Interpreter inline-code tag (excluding `git -c` and script-file invocations whose script args happen to contain `-c`/`-e`).
	for (const c of parsed.commands) {
		if (c.program === "git") continue;
		if (extractScript(c, env)) continue;
		if (tagsOf(c, env).has("inline-code")) return true;
	}

	// 3. Expanded standard nested shell `-c` with at least one command that is neither `onlySetsDir` nor `readonly`.
	if (parsed.inlineShell === true) {
		return parsed.commands.some((c) => !onlySetsDir(c) && !tagsOf(c, env).has("readonly"));
	}

	return false;
}

/** Single-line actionable tip appended to non-hard-deny block reasons for inline-code calls. */
export function inlineBlockHint(): string {
	return "Tip: save reusable inline code to a standalone project script file (e.g. scripts/...) and run that file so pi-guard can allowlist it by SHA-256 checksum.";
}

/** Single-line `[pi-guard tip]` note appended to tool_result after asked inline-code runs. */
export function inlineResultTip(): string {
	return "[pi-guard tip] For reusable inline code, save it to a standalone project script file and run that file so pi-guard can allowlist it by SHA-256 checksum (re-asks only if the file changes).";
}

/** Session-scoped cooldown tracker for post-run inline-code tips (hints on 1st, 4th, 7th... asked call). */
export class SuggestionTracker {
	private askedCount = 0;

	recordAskedInline(): boolean {
		this.askedCount += 1;
		return (this.askedCount - 1) % COOLDOWN_INLINE_PROMPTS === 0;
	}

	reset(): void {
		this.askedCount = 0;
	}
}
