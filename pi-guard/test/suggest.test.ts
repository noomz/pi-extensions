import { describe, expect, test } from "bun:test";
import { prepare } from "../src/decide.ts";
import type { Env } from "../src/effects.ts";
import {
	COOLDOWN_INLINE_PROMPTS,
	inlineBlockHint,
	inlineResultTip,
	isInlineCodeCall,
	SCRIPT_GUIDELINE,
	SuggestionTracker,
} from "../src/suggest.ts";

const ROOT = "/home/dev/proj";
const HOME = "/home/dev";
const env: Env = { root: ROOT, home: HOME, cdpath: false };

const prepBash = (command: string, cwd = ROOT) => prepare({ tool: "bash", input: { command } }, { env, cwd });

describe("V11: SCRIPT_GUIDELINE", () => {
	test("is a concise single-line guideline mentioning inline code, script files, and SHA-256 allowlisting", () => {
		expect(SCRIPT_GUIDELINE.length).toBeGreaterThan(20);
		expect(SCRIPT_GUIDELINE).not.toContain("\n");
		expect(SCRIPT_GUIDELINE).toContain("python -c");
		expect(SCRIPT_GUIDELINE).toContain("node -e");
		expect(SCRIPT_GUIDELINE).toContain("bun -e");
		expect(SCRIPT_GUIDELINE).toContain("bash -c");
		expect(SCRIPT_GUIDELINE).toContain("heredoc");
		expect(SCRIPT_GUIDELINE).toContain("SHA-256");
	});
});

describe("V12: isInlineCodeCall & inlineBlockHint", () => {
	test("detects interpreter inline-code flags", () => {
		for (const cmd of [
			"python -c 'print(1)'",
			"python3 -c 'print(1)'",
			"python3.12 -c 'print(1)'",
			"python3 -W ignore -c 'print(1)'",
			"node -e 'console.log(1)'",
			"node --eval 'console.log(1)'",
			"node -p '1 + 1'",
			"node --print '1 + 1'",
			"bun -e 'console.log(1)'",
			"bun --eval 'console.log(1)'",
			"perl -e 'print 1'",
			"perl -E 'say 1'",
			"ruby -e 'puts 1'",
			"php -r 'echo 1;'",
			"deno eval 'console.log(1)'",
			"cd sub && node -e 'console.log(1)'",
		]) {
			expect({ cmd, inline: isInlineCodeCall(prepBash(cmd), env) }).toEqual({ cmd, inline: true });
		}
	});

	test("detects heredoc, here-string, stdin scripts, and unexpanded shell -c", () => {
		for (const cmd of [
			"python3 <<'EOF'\nprint(1)\nEOF",
			"python3 - <<'EOF'\nprint(1)\nEOF",
			"node <<< 'console.log(1)'",
			"cat script.py | python3",
			"bash -s <<'EOF'\necho hi\nEOF",
			"bash -lc 'rm -rf build'",
			'bash -c "$CMD"',
			"bash -c 'echo (('",
		]) {
			expect({ cmd, inline: isInlineCodeCall(prepBash(cmd), env) }).toEqual({ cmd, inline: true });
		}
	});

	test("detects expanded nested shell -c only when non-readonly", () => {
		for (const cmd of [
			"bash -c 'echo hi > out.txt'",
			"bash -c 'npm run build'",
			"/bin/bash -c 'rm -rf dist'",
			"sh -ec 'cd src && rm -rf tmp'",
		]) {
			expect({ cmd, inline: isInlineCodeCall(prepBash(cmd), env) }).toEqual({ cmd, inline: true });
		}
		for (const cmd of [
			"bash -c 'ls'",
			"bash -c 'cd src && ls'",
			"sh -c 'git status'",
			"bash -c ''",
		]) {
			expect({ cmd, inline: isInlineCodeCall(prepBash(cmd), env) }).toEqual({ cmd, inline: false });
		}
	});

	test("returns false for non-bash tools, git -c, pure readonly commands, and script-file invocations", () => {
		expect(isInlineCodeCall(prepare({ tool: "edit", input: { path: "a.ts" } }, { env, cwd: ROOT }), env)).toBe(false);
		expect(isInlineCodeCall(prepare({ tool: "write", input: { path: "a.ts" } }, { env, cwd: ROOT }), env)).toBe(false);

		for (const cmd of [
			"git -c user.name=dev status",
			"git -c core.autocrlf=false diff",
			"ls -la",
			"npm test",
			"bash ./scripts/task.sh",
			"bash ./scripts/task.sh -c report",
			"bash -o pipefail ./scripts/task.sh -c report -s",
			"python3 ./scripts/run.py",
			"python3 -s ./scripts/run.py -c prod",
			"node ./scripts/run.js -e dev -p 3000",
			"bun ./scripts/run.ts -e dev",
			"deno run ./scripts/run.ts eval",
			"perl ./scripts/run.pl -e foo",
			"ruby ./scripts/run.rb -e foo",
			"php ./scripts/run.php -r foo",
			"./scripts/deploy.sh --env prod",
		]) {
			expect({ cmd, inline: isInlineCodeCall(prepBash(cmd), env) }).toEqual({ cmd, inline: false });
		}
	});

	test("inlineBlockHint returns a single-line actionable tip", () => {
		const hint = inlineBlockHint();
		expect(hint.length).toBeGreaterThan(20);
		expect(hint).not.toContain("\n");
		expect(hint).toContain("SHA-256");
	});
});

describe("V13: inlineResultTip & SuggestionTracker", () => {
	test("inlineResultTip returns a single-line [pi-guard tip] note", () => {
		const tip = inlineResultTip();
		expect(tip.startsWith("[pi-guard tip]")).toBe(true);
		expect(tip).not.toContain("\n");
		expect(tip).toContain("SHA-256");
	});

	test("SuggestionTracker fires on 1st, 4th, 7th call and resets cleanly", () => {
		expect(COOLDOWN_INLINE_PROMPTS).toBe(3);
		const tracker = new SuggestionTracker();
		const seq = Array.from({ length: 8 }, () => tracker.recordAskedInline());
		expect(seq).toEqual([true, false, false, true, false, false, true, false]);

		tracker.reset();
		const afterReset = Array.from({ length: 4 }, () => tracker.recordAskedInline());
		expect(afterReset).toEqual([true, false, false, true]);
	});
});
