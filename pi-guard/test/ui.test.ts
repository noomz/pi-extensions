import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { StdinBuffer, visibleWidth } from "@earendil-works/pi-tui";
import { ansiTheme as t, askSample, env, mainSample, rmSample, rulesSample, sshSample, taintSample, transcriptSample } from "../bench/ui-samples.ts";
import { parseRule, type Rule } from "../src/rules.ts";
import { analyse, DEFAULT_THRESHOLDS, type Decision } from "../src/decide.ts";
import { userChoice } from "../src/log.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { defaultWhat, planOffers } from "../src/offers.ts";
import { hashScript, type ScriptEntry, shortHash } from "../src/scripts.ts";
import type { Boundary } from "../src/boundary.ts";
import { buildSocketCard, SocketCardState, socketCardScreen } from "../src/ui.ts";
import { AskState, allowTag, askScreen, boundaryLines, boundaryPrompt, buildAskModel, buildFolderCard, buildWallModel, FolderCardState, folderCardScreen, KEY_GUARD_MS, KEY_SETTLE_MS, KeyGuard, OffState, offScreen, PASTE_GUARD_MS, keyName, renderAsk, renderRules, renderTranscript, scriptPickerRows, statusText, WallState, wallScreen, withTag } from "../src/ui.ts";

const strip = (lines: string[]) => lines.map((l) => l.replace(/\x1b\[[0-9;]*m/g, ""));

function screens() {
	const main = mainSample();
	const remember = mainSample();
	remember.state.handle("a");
	const details = mainSample();
	details.state.handle("e");
	const ssh = sshSample();
	const sshDetails = sshSample();
	sshDetails.state.handle("e");
	const rm = rmSample();
	const taint = taintSample();
	const taintDiff = taintSample();
	taintDiff.state.handle("d");
	const rules = rulesSample();
	const tr = transcriptSample();
	return {
		blocked: (w: number) => renderTranscript(tr.blocked.reason, tr.rows, { auto: 18, asking: 0, blocked: 1 }, w, t),
		main: (w: number) => renderAsk(main.model, main.state, w, t),
		remember: (w: number) => renderAsk(remember.model, remember.state, w, t),
		details: (w: number) => renderAsk(details.model, details.state, w, t),
		ssh: (w: number) => renderAsk(ssh.model, ssh.state, w, t),
		sshDetails: (w: number) => renderAsk(sshDetails.model, sshDetails.state, w, t),
		rmOnce: (w: number) => renderAsk(rm.model, rm.state, w, t),
		tainted: (w: number) => renderAsk(taint.model, taint.state, w, t),
		taintedDiff: (w: number) => renderAsk(taintDiff.model, taintDiff.state, w, t),
		rules: (w: number) => renderRules(rules.state, w, t),
	};
}

describe("screens render within the width", () => {
	const all = screens();
	for (const [name, render] of Object.entries(all)) {
		for (const width of [80, 120]) {
			test(`${name} @ ${width}`, () => {
				const lines = render(width);
				for (const l of lines) expect(visibleWidth(l)).toBeLessThanOrEqual(width);
				expect(strip(lines)).toMatchSnapshot();
			});
		}
		test(`${name} @ 50 (narrow) wraps without overflow`, () => {
			for (const l of render(50)) expect(visibleWidth(l)).toBeLessThanOrEqual(50);
		});
	}
});

describe("screen content", () => {
	const s = screens();
	const text = (lines: string[]) => strip(lines).join("\n");
	test("main: header, dimmed cd, effects, reason, keys", () => {
		const m = text(s.main(120));
		expect(m).toContain("◆ pi-guard  wants to run");
		expect(m).toContain("[risk med · 0.38]");
		expect(m).toContain("$ cd ~/proj && pnpm test");
		expect(m).toContain("needs OK: pnpm test · in ~/proj · no network · runs package scripts");
		expect(m).toContain(" ⏎ y  Allow once     s  This session     a  Always…     n  Deny     e  Details");
		// the cd part is dim, the part needing OK is bright and bold
		const cmdLine = s.main(120).find((l) => l.includes("pnpm test") && l.includes("$")) as string;
		expect(cmdLine).toContain(t.fg("dim", "cd ~/proj"));
		expect(cmdLine).toContain(t.bold(t.fg("text", "pnpm test")));
	});
	test("remember: pickers, plain rule, examples, soundness line", () => {
		const r = text(s.remember(120));
		expect(r).toContain("WHERE");
		expect(r).toContain("this project  ~/proj");
		expect(r).toContain("allow pnpm test in ./**");
		expect(r).toContain("✓ pnpm test   ✓ cd ~/proj && pnpm test");
		expect(r).toContain("? pnpm test --update   ? pnpm test; rm -rf src");
		expect(r).toContain("✓ no wider than what you approved");
	});
	test("details: parsed roles, checks, what Jev saw from the real state, probabilities", () => {
		const d = text(s.details(120));
		expect(d).toMatch(/cd ~\/proj\s+sets dir/);
		expect(d).toMatch(/pnpm test\s+needs OK/);
		expect(d).toContain("near miss:");
		expect(d).toContain("pnpm lint … (project) — other subcommand");
		expect(d).toContain("“run the tests and fix the failing one”");
		expect(d).toContain("earlier    2 messages");
		expect(d).toContain("git        main · 3 changed");
		expect(d).toContain("AGENTS.md  “use pnpm; tests: pnpm test”");
		expect(d).toContain("allow 0.62 ██████░░░░");
	});
	test("rm -rf dist: only Allow once, with a reason", () => {
		const r = text(s.rmOnce(120));
		expect(r).not.toContain("This session");
		expect(r).not.toContain("Always…");
		expect(r).toContain("Can't remember this one: commands that delete are approved one at a time.");
	});
	test("tainted: warning header, chip, file + steps, diff, keys", () => {
		const missing = askSample("git push origin topic", { taint: true });
		expect(text(renderAsk(missing.model, missing.state, 120, t))).toContain("Outgoing patch unavailable.");
		const r = text(s.tainted(120));
		expect(r).toContain("wants to send data out");
		expect(r).toContain("[after secret read]");
		expect(r).toContain("This session read .env.production 2 steps ago");
		expect(r).not.toContain("rule is paused");
		expect(r).toContain("diff to push: 1 commit · deploy/config.ts · no secret values found in the diff");
		expect(r).toContain(" ⏎ y  Push once     d  Show diff     n  Deny     u  Clear mark");
		expect(s.tainted(120)[1]).toContain(t.bold(t.fg("warning", "◆ pi-guard")));
		expect(text(s.taintedDiff(120))).toContain("a1b2c3d fix: deploy reads PORT");
	});
	test("rules: tabs, rows with counts, notes, keys", () => {
		const r = text(s.rules(120));
		expect(r).toContain("all 9  project 4  global 4  session 1");
		expect(r).toMatch(/allow git push … \(no force\) \+network\s+project\s+6×\s+1d/);
		expect(r).toMatch(/deny\s+npm publish …/);
		expect(r).toMatch(/allow npm run …\s+config/);
		expect(r).toContain("▲ 5 notes");
		expect(r).toContain('pi-guard.json rule 1: read prose "npm run * is fine in this project" as "npm run *"');
		expect(r).toContain(" e  Edit    m  Move scope    d  Delete    t  Test a command    /  Filter    o  Open file");
	});
});

test("mixed card marks a covered forge read in both views", () => {
	const { model } = askSample("gh issue view 17 && pnpm test");
	expect(model.parts.map((part) => part.role)).toEqual(["readonly", "needs"]);
	expect(model.effects).toContain("needs OK: pnpm test");
	expect(model.details.parsed[0].role).toBe("read-only");
});

describe("card for a call the policy allowed, after a sandboxed run", () => {
	const WHY = "after a sandboxed run this call gets a card: it hit a wall in the sandbox before";
	const rule = (s: string) => parseRule(s, env).rule as Rule;
	const card = (command: string, rules: Rule[], over: Partial<Decision> = {}) => {
		const s = askSample(command, { rules });
		const decision: Decision = { ...s.decision, ...over, decision: "ask" };
		return buildAskModel({ tool: "bash", label: command, cwd: env.root, env, decision, plan: { uncovered: [], options: [] }, saved: s.store.all(), thresholds: DEFAULT_THRESHOLDS, trusted: true, allowedWhy: WHY });
	};
	test("names every matched rule, states the real cause, and lists only the parts that act", () => {
		const m = card("cd ~/proj && git status && pnpm test && npm test", [rule("pnpm test"), rule("npm test")]);
		expect(m.reason).toBe(`Your rules “pnpm test”, “npm test” and read-only checks cover it, but ${WHY}. Jev was not asked.`);
		expect(m.effects).toStartWith("needs OK: pnpm test, npm test ·");
	});
	test("a rule matched twice is named once", () => {
		const npmTest = rule("npm test");
		expect(card("npm test", [npmTest], { matched: [npmTest, npmTest] }).reason).toStartWith(`Your rule “npm test” covers it, but ${WHY}.`);
	});
	test("a call Jev allowed does not claim a rule covers it", () => {
		const m = card("pnpm test", [], { stage: "jev", jev: { probabilities: { allow: 0.9 }, latencyMs: 1 }, matched: [rule("npm test")] });
		expect(m.reason).toBe(`Jev allowed it, but ${WHY}.`);
	});
});

describe("ask card lead for commands on a host", () => {
	const HOST = "tester@192.0.2.20";
	const lsLocal = parseRule("ls *", env).rule as Rule;
	const card = (command: string, rules: Rule[]) => {
		const { model, state } = askSample(command, { rules });
		return strip(renderAsk(model, state, 160, t)).join("\n");
	};
	const views = (command: string, theme = t) => {
		const { model, state } = askSample(command);
		const render = () => strip(renderAsk(model, state, 180, theme)).join("\n");
		const main = render();
		state.handle("e");
		return [main, render()];
	};
	test("SSH scripts keep their list and pipe operators in both views", () => {
		const command = "ssh alpha 'false || printf fallback | wc -c'; ssh beta pwd";
		for (const view of views(command)) {
			expect(view).toContain(command);
			expect(view).toMatch(/on alpha[^\n]*: false \|\| printf fallback \| wc -c/);
			expect(view).toMatch(/on beta[^\n]*: pwd/);
		}
	});
	test("SSH scripts keep executable paths, assignments, wrappers and write targets", () => {
		for (const command of ["ssh alpha ./tools/date", "ssh alpha sh -s <<'SH'\n  LC_ALL=C command printf sample > report.txt\nSH"]) {
			for (const view of views(command)) expect(view).toContain(command.replaceAll("\n", "\\n"));
		}
	});
	test("SSH control characters in executable names and arguments render as printable escapes", () => {
		const theme = { ...t, fg: (color: Parameters<typeof t.fg>[0], value: string) => {
			expect(value).not.toContain("\x07");
			return t.fg(color, value);
		} };
		for (const command of [`ssh alpha "printf 'x\x07y'"`, `ssh alpha "'x\x07y'"`]) {
			for (const view of views(command, theme)) {
				expect(view).toContain("x\\u0007y");
				expect(view).not.toContain("\x07");
			}
		}
	});
	test("a literal absolute path on the host keeps its spelling", () => {
		for (const view of views("ssh alpha ls /remote-home/docs")) {
			expect(view).toContain("/remote-home/docs");
			expect(view).not.toContain("~/docs");
		}
	});
	test("opaque SSH operands under the local home stay literal", () => {
		for (const view of views("ssh -p 2222 alpha ls /home/dev/docs")) expect(view).not.toContain("~/docs");
	});
	test("disconnected heredocs show the transport and have no remote approval roles", () => {
		for (const call of ["ssh -n alpha sh -s <<'SH'", "ssh alpha -Tn sh -s <<'SH'", "ssh alpha sh -s 3<<'SH'", "ssh alpha sh -s <<'SH' 0>&1", "ssh alpha sh -s <<'SH' </dev/null"]) {
			for (const view of views(call + "\nprintf sample\nSH")) {
				expect(view).toContain(call);
				expect(view).not.toContain("alpha: printf");
				expect(view).not.toMatch(/on alpha[^\n]*: printf sample/);
			}
		}
	});
	test("commands on different hosts or in different directories have no shared cwd", () => {
		for (const host of ["alpha", "beta"]) {
			const command = `ssh alpha 'cd /srv && pwd' && ssh ${host} 'cd /tmp && pwd'`;
			const view = card(command, []);
			expect(view).toContain(command);
			expect(view).not.toContain(` · in /tmp on ${host}`);
		}
	});
	test("expanded coverage names the one command that still needs approval", () => {
		const rule = parseRule({ program: "swift", argv: ["build"], host: HOST }, env).rule as Rule;
		const command = `cd /tmp/work; ssh -T ${HOST} bash -s <<'SH'\ncd ~/app && swift build && pnpm test\nSH`;
		const view = card(command, [rule]);
		expect(view).toContain("cd ~/app && swift build && pnpm test");
		expect(view).toContain(`needs OK: ${HOST}: pnpm test ·`);
	});
	test("an opaque SSH command stays visible with its transport options", () => {
		expect(card("ssh -p 2222 build-mac ls", [])).toContain("$ ssh -p 2222 build-mac ls");
	});
	test("one host, no rule on it: the lead names the host, not a local rule", () => {
		const c = card(`ssh -o BatchMode=yes ${HOST} "ls -a /tmp/x; ls /Library/x; swift test --help | grep -A2 build-system"`, [lsLocal]);
		expect(c).toContain(`No rule covers commands on ${HOST}.`);
		expect(c).not.toContain("Your rule");
	});
	test("several hosts: the lead names each", () => {
		expect(card(`ssh ${HOST} swift build && ssh build-mac swift build`, [lsLocal])).toContain(`No rule covers commands on ${HOST} or build-mac.`);
	});
	test("a rule on the same host is still named", () => {
		const swift = parseRule({ program: "swift", argv: ["build"], extraArgs: true, host: HOST }, env).rule as Rule;
		expect(card(`ssh ${HOST} swift test`, [swift])).toContain("Your rule “swift build …” doesn't cover it.");
	});
	test("local and host commands both uncovered: the general lead stays", () => {
		expect(card(`make all && ssh ${HOST} swift build`, [])).toContain("No saved rule covers it.");
	});
});

describe("ask card key guard", () => {
	test("the wait starts when the card shows, not when it is made", () => {
		let now = 1000;
		const g = new KeyGuard(() => now);
		expect(KEY_GUARD_MS).toBe(400);
		now += 5000;
		g.shown();
		now += 100;
		expect(g.accept()).toBe(false);
	});
	test("input counts only after KEY_GUARD_MS of quiet; each early key restarts the wait", () => {
		let now = 0;
		const g = new KeyGuard(() => now);
		g.shown();
		now = 399;
		expect(g.accept()).toBe(false);
		now = 798;
		expect(g.accept()).toBe(false);
		now = 1198;
		expect(g.accept()).toBe(true);
		g.shown();
		expect(g.accept()).toBe(true);
	});
	test("focus regained restarts the wait; a key before the first render starts it", () => {
		let now = 0;
		const g = new KeyGuard(() => now);
		expect(g.accept()).toBe(false);
		now = 400;
		expect(g.accept()).toBe(true);
		g.refocused();
		expect(g.accept()).toBe(false);
	});
});

describe("ask card key guard: bursts and pastes", () => {
	const picker = () => {
		const { state } = mainSample();
		state.handle("a");
		return state;
	};
	/** A guard past its quiet time on a real card state, the keys that acted with what the card answered, and a way to let the settle time pass. */
	function ready(state: AskState = mainSample().state) {
		let now = 0;
		const timers = new Set<() => void>();
		const acted: string[] = [];
		const answers: unknown[] = [];
		const g = new KeyGuard(
			() => now,
			(fn, ms) => {
				expect(ms).toBe(KEY_SETTLE_MS);
				const run = () => {
					timers.delete(run);
					fn();
				};
				timers.add(run);
				return () => void timers.delete(run);
			},
		);
		g.shown();
		now = KEY_GUARD_MS;
		const key = (data: string) =>
			g.key(
				data,
				() => {
					acted.push(data);
					answers.push(state.handle(keyName(data)));
				},
				state.reads(keyName(data)),
			);
		/** The card's one StdinBuffer, which splits each chunk the way pi-tui does and joins a sequence cut across chunks. */
		const buf = new StdinBuffer();
		buf.on("data", (data) => key(data));
		buf.on("paste", (text) => key(`\x1b[200~${text}\x1b[201~`));
		const chunk = (data: string) => buf.process(data);
		const settle = () => {
			now += KEY_SETTLE_MS;
			for (const run of [...timers]) run();
		};
		return { g, state, acted, answers, chunk, settle, wait: (ms: number) => void (now += ms) };
	}

	test("one key acts once the settle time passes with no other input", () => {
		const { acted, chunk, settle } = ready();
		chunk("y");
		expect(acted).toEqual([]);
		settle();
		expect(acted).toEqual(["y"]);
	});
	test("an arrow and a Kitty key are one key each", () => {
		for (const seq of ["\x1b[A", "\x1b[13u"]) {
			const { acted, chunk, settle } = ready(picker());
			chunk(seq);
			settle();
			expect(acted).toEqual([seq]);
		}
	});
	test("an SGR mouse report is one input, so it starts the short wait and not the long one", () => {
		const { acted, chunk, settle, wait } = ready();
		chunk("\x1b[<0;10;5M");
		settle();
		wait(KEY_GUARD_MS);
		chunk("y");
		settle();
		expect(acted).toEqual(["y"]);
	});
	test("keys that share a chunk all drop and the quiet time starts again", () => {
		for (const text of ["hello\r", "yes\r", "yy", "\x1b[B\r"]) {
			const { acted, chunk, settle, wait } = ready();
			chunk(text);
			settle();
			wait(PASTE_GUARD_MS - KEY_SETTLE_MS - 1);
			chunk("\r");
			settle();
			expect(acted).toEqual([]);
			wait(PASTE_GUARD_MS);
			chunk("\r");
			settle();
			expect(acted).toEqual(["\r"]);
		}
	});
	test("Enter 300 ms or 450 ms after a paste or a burst does not act", () => {
		for (const text of ["\x1b[200~hello\x1b[201~", "hello", "yello"]) {
			for (const gap of [300, 450]) {
				const { acted, chunk, settle, wait } = ready();
				chunk(text);
				settle();
				wait(gap - KEY_SETTLE_MS);
				chunk("\r");
				settle();
				expect(acted).toEqual([]);
			}
		}
	});
	test("Enter 1600 ms after a paste acts", () => {
		const { acted, chunk, settle, wait } = ready();
		chunk("\x1b[200~hello\x1b[201~");
		settle();
		wait(1600 - KEY_SETTLE_MS);
		chunk("\r");
		settle();
		expect(acted).toEqual(["\r"]);
	});
	test("an early key after a paste does not shorten the wait", () => {
		const { acted, chunk, settle, wait } = ready();
		chunk("\x1b[200~hello\x1b[201~");
		wait(300);
		chunk("\r");
		settle();
		wait(500);
		chunk("\r");
		settle();
		expect(acted).toEqual([]);
	});
	test("a key the card does not know never acts and starts the quiet time again", () => {
		const { acted, chunk, settle, wait } = ready();
		chunk("t");
		settle();
		wait(100);
		chunk("s");
		settle();
		expect(acted).toEqual([]);
		wait(KEY_GUARD_MS);
		chunk("s");
		settle();
		expect(acted).toEqual(["s"]);
	});
	test("Always picker: letters typed at 110 ms per key and then Enter do not save", () => {
		const { state, acted, answers, chunk, settle, wait } = ready();
		chunk("a");
		settle();
		expect(state.view).toBe("remember");
		for (const k of ["n", "e", "e", "d", "\r"]) {
			wait(110 - KEY_SETTLE_MS);
			chunk(k);
			settle();
		}
		expect(acted).toEqual(["a"]);
		expect(answers).toEqual([undefined]);
		expect(state.view).toBe("remember");
	});
	test("a key the card shows no use for starts the quiet time again", () => {
		for (const [state, k] of [
			[mainSample().state, "d"],
			[mainSample().state, "u"],
			[rmSample().state, "s"],
			[rmSample().state, "a"],
			[taintSample().state, "a"],
			[taintSample().state, "s"],
		] as const) {
			const { acted, chunk, settle, wait } = ready(state);
			chunk(k);
			settle();
			wait(100);
			chunk("y");
			settle();
			expect(acted).toEqual([]);
			wait(KEY_GUARD_MS);
			chunk("y");
			settle();
			expect(acted).toEqual(["y"]);
		}
	});
	test("an escape sequence cut across two chunks is one key", () => {
		const { acted, chunk, settle } = ready(picker());
		chunk("\x1b[");
		chunk("B");
		settle();
		expect(acted).toEqual(["\x1b[B"]);
	});
	test("restart drops a held key and waits the given time", () => {
		const { g, acted, chunk, settle, wait } = ready();
		chunk("y");
		g.restart(1000);
		settle();
		wait(900);
		chunk("y");
		settle();
		expect(acted).toEqual([]);
		wait(1000);
		chunk("y");
		settle();
		expect(acted).toEqual(["y"]);
	});
	test("a second key inside the settle time drops both, however the chunks split", () => {
		const { acted, chunk, settle, wait } = ready();
		chunk("y");
		wait(KEY_SETTLE_MS - 1);
		chunk("\r");
		settle();
		expect(acted).toEqual([]);
	});
	test("a bracketed paste never acts and starts the quiet time again", () => {
		for (const text of ["\x1b[200~y\x1b[201~", "\x1b[200~hello\r\x1b[201~", "\x1b[200~hello\x1b[201~\r"]) {
			const { acted, chunk, settle, wait } = ready();
			chunk(text);
			settle();
			wait(100);
			chunk("\r");
			settle();
			expect(acted).toEqual([]);
		}
	});
	test("drop cancels a held key", () => {
		const { g, acted, chunk, settle } = ready();
		chunk("y");
		g.drop();
		settle();
		expect(acted).toEqual([]);
	});
});

describe("card focus from the keyboard", () => {
	const [RIGHT, LEFT, TAB, BACKTAB, ENTER] = ["\x1b[C", "\x1b[D", "\t", "\x1b[Z", "\r"];
	/** A card past its quiet time; press sends each key on its own, then lets it settle. */
	function card<S extends { handle(k: string): unknown; reads(k: string): boolean }>(state: S) {
		let now = 0;
		const timers = new Set<() => void>();
		const answers: unknown[] = [];
		const g = new KeyGuard(
			() => now,
			(fn) => {
				timers.add(fn);
				return () => void timers.delete(fn);
			},
		);
		g.shown();
		now = KEY_GUARD_MS;
		const chunk = (data: string) => {
			g.key(data, () => answers.push(state.handle(keyName(data))), state.reads(keyName(data)));
		};
		const wait = (ms: number) => {
			now += ms;
			for (const run of [...timers]) {
				timers.delete(run);
				run();
			}
		};
		const press = (...keys: string[]) => {
			for (const k of keys) {
				chunk(k);
				wait(KEY_SETTLE_MS);
			}
			return answers.at(-1);
		};
		return { state, answers, press, chunk, wait };
	}
	const shown = (st: AskState) => strip(renderAsk(st.model, st, 140, t)).join("\n");

	test("Enter with no arrow presses Allow once, the focused button", () => {
		const { state, press } = card(mainSample().state);
		expect(shown(state)).toContain("⏎ y  Allow once");
		expect(press(ENTER)).toEqual({ kind: "once" });
	});
	test("→ moves the ⏎ to each button in turn and Enter presses the one it shows", () => {
		const buttons: [string, (st: AskState, r: unknown) => void][] = [
			["⏎ y  Allow once", (_, r) => expect(r).toEqual({ kind: "once" })],
			["⏎ s  This session", (_, r) => expect(r).toEqual({ kind: "save", where: "session", what: "exact" })],
			["⏎ a  Always…", (st) => expect(st.view).toBe("remember")],
			["⏎ n  Deny", (_, r) => expect(r).toEqual({ kind: "deny" })],
			["⏎ e  Details", (st) => expect(st.view).toBe("details")],
		];
		buttons.forEach(([label, check], i) => {
			const { state, press } = card(mainSample().state);
			press(...Array(i).fill(RIGHT));
			const text = shown(state);
			expect(text).toContain(label);
			expect(text.match(/⏎/g)).toHaveLength(1);
			check(state, press(ENTER));
		});
	});
	test("moving focus on a narrow card keeps buttons in the same cells", () => {
		const { model, state } = mainSample();
		const regions = () => askScreen(model, state, 45, t).regions;
		const before = regions();
		for (const _ of before) {
			state.handle("right");
			expect(regions()).toEqual(before);
		}
	});
	test("focus skips the session shortcut when the saved default is unavailable", () => {
		const { model } = mainSample();
		const state = new AskState(model, { session: "trust" });
		expect(state.reads("s")).toBe(false);
		expect(shown(state)).not.toContain("This session");
		state.handle("right");
		expect(shown(state)).toContain("⏎ a  Always…");
	});
	test("← and Shift-Tab wrap back to Details; Tab moves right like →", () => {
		for (const k of [LEFT, BACKTAB]) {
			const { state, press } = card(mainSample().state);
			press(k, ENTER);
			expect(state.view).toBe("details");
		}
		expect(card(mainSample().state).press(TAB, ENTER)).toEqual({ kind: "save", where: "session", what: "exact" });
		expect(card(mainSample().state).press(RIGHT, LEFT, ENTER)).toEqual({ kind: "once" });
	});
	test("tainted card: → reaches Show diff and Clear mark", () => {
		const diff = card(taintSample().state);
		diff.press(RIGHT, ENTER);
		expect(diff.state.showDiff).toBe(true);
		const clear = card(taintSample().state);
		clear.press(RIGHT, RIGHT, RIGHT);
		expect(shown(clear.state)).toContain("⏎ u  Clear mark");
		expect(clear.press(ENTER)).toEqual({ kind: "clear" });
	});
	test("a paste or text sent with its Enter never presses the focused button", () => {
		for (const chunks of [["\x1b[200~ok\r\x1b[201~"], ["o", "k", ENTER]]) {
			const { state, answers, press, chunk, wait } = card(mainSample().state);
			press(RIGHT, RIGHT, RIGHT);
			expect(shown(state)).toContain("⏎ n  Deny");
			const before = answers.length;
			for (const data of chunks) chunk(data);
			wait(300);
			chunk(ENTER);
			wait(KEY_SETTLE_MS);
			expect(answers.length).toBe(before);
		}
	});
	test("/guard off card: Enter keeps the guard on; → or Tab to Turn off, then Enter turns it off", () => {
		const off = card(new OffState());
		expect(strip(offScreen(off.state, 100, t).lines).join("\n")).toContain("⏎ n/esc  Keep on");
		expect(off.press(ENTER)).toBe(false);
		for (const k of [RIGHT, LEFT, TAB, BACKTAB]) {
			const c = card(new OffState());
			c.press(k);
			expect(strip(offScreen(c.state, 100, t).lines).join("\n")).toContain("⏎ y  Turn off");
			expect(c.press(ENTER)).toBe(true);
		}
	});
});

describe("ask card keys", () => {
	test("enter / y allow once; n denies; esc cancels (blocked like deny, logged apart)", () => {
		for (const k of ["\r", "y"]) expect(mainSample().state.handle(keyName(k))).toEqual({ kind: "once" });
		expect(mainSample().state.handle(keyName("n"))).toEqual({ kind: "deny" });
		expect(mainSample().state.handle(keyName("\x1b"))).toEqual({ kind: "deny", cancelled: true });
	});
	test("s saves for this session with the default WHAT", () => {
		expect(mainSample().state.handle("s")).toEqual({ kind: "save", where: "session", what: "exact" });
	});
	test("e toggles details; esc in details goes back instead of denying", () => {
		const { state } = mainSample();
		state.handle("e");
		expect(state.view).toBe("details");
		expect(state.handle(keyName("\x1b"))).toBeUndefined();
		expect(state.view).toBe("main");
	});
	test("rm -rf dist: s and a do nothing", () => {
		const { state } = rmSample();
		expect(state.handle("s")).toBeUndefined();
		state.handle("a");
		expect(state.view).toBe("main");
	});
	test("tainted: u clears the mark, d toggles the diff, s is ignored", () => {
		const { state } = taintSample();
		expect(state.handle("s")).toBeUndefined();
		state.handle("d");
		expect(state.showDiff).toBe(true);
		expect(state.handle("u")).toEqual({ kind: "clear" });
	});
	test("tainted ssh to one host: s allows that host for the session", () => {
		const { model, state } = askSample("rsync -a out/ tester@192.0.2.20:/tmp/x/ && ssh -T tester@192.0.2.20 ls", { taint: true });
		expect(model.tainted).toBe(true);
		expect(strip(renderAsk(model, state, 140, t)).join("\n")).toContain("tester@192.0.2.20 this session");
		expect(state.handle("s")).toEqual({ kind: "egress", host: "tester@192.0.2.20" });
	});
});

describe("the keys each ask view reads", () => {
	const named = ["enter", "escape", "up", "down", "left", "right", "tab", "shift+tab"];
	const keys = [...named, ..."abcdefghijklmnopqrstuvwxyz 1/"];
	const open = (state: AskState, k: string) => {
		state.handle(k);
		return state;
	};
	const views: [string, () => AskState, string[]][] = [
		["main", () => mainSample().state, ["enter", "escape", "left", "right", "tab", "shift+tab", "a", "e", "n", "s", "y"]],
		["details", () => open(mainSample().state, "e"), ["enter", "escape", "left", "right", "tab", "shift+tab", "a", "e", "n", "s", "y"]],
		["Always picker", () => open(mainSample().state, "a"), named],
		["nothing to remember", () => rmSample().state, ["enter", "escape", "left", "right", "tab", "shift+tab", "e", "n", "y"]],
		["tainted", () => taintSample().state, ["enter", "escape", "left", "right", "tab", "shift+tab", "d", "e", "n", "u", "y"]],
		["tainted with one host", () => askSample("rsync -a out/ tester@192.0.2.20:/tmp/x/ && ssh -T tester@192.0.2.20 ls", { taint: true }).state, ["enter", "escape", "left", "right", "tab", "shift+tab", "d", "e", "n", "s", "u", "y"]],
	];
	for (const [name, make, reads] of views) {
		test(`${name}: reads ${reads.join(" ")} and no other key does anything`, () => {
			const state = make();
			expect(keys.filter((k) => state.reads(k))).toEqual(reads);
			const shape = (s: AskState) => [s.view, s.col, s.whereIdx, s.whatIdx, s.showDiff, s.focus];
			for (const k of keys.filter((k) => !reads.includes(k))) {
				const before = shape(state);
				expect(state.handle(k)).toBeUndefined();
				expect(shape(state)).toEqual(before);
			}
		});
	}
});

describe("Always… step keys", () => {
	test("default choice saves project + exact", () => {
		const { state } = mainSample();
		state.handle("a");
		expect(state.view).toBe("remember");
		expect(state.handle(keyName("\r"))).toEqual({ kind: "save", where: "project", what: "exact" });
	});
	test("arrows move WHERE and WHAT; esc goes back", () => {
		const { state } = mainSample();
		state.handle("a");
		state.handle(keyName("\x1b[B")); // down: WHERE -> everywhere
		state.handle(keyName("\x1b[C")); // right: WHAT column
		state.handle(keyName("\x1b[B")); // down: WHAT -> any args
		expect(state.handle(keyName("\r"))).toEqual({ kind: "save", where: "global", what: "args" });
		state.handle(keyName("\x1b"));
		expect(state.view).toBe("main");
	});
	test("cursor never leaves the list", () => {
		const { state } = mainSample();
		state.handle("a");
		for (let i = 0; i < 10; i++) state.handle("down");
		state.handle("right");
		for (let i = 0; i < 10; i++) state.handle("down");
		const sel = state.selected();
		expect(sel?.where).toBe("session");
		expect(sel).toBeDefined();
	});
});

describe("rules manager keys", () => {
	test("tabs filter rows; e/m/d act on the selected row; esc closes", () => {
		const { state } = rulesSample();
		state.handle("right");
		expect(state.tab).toBe("project");
		expect(state.visible().every((r) => r.scope === "project")).toBe(true);
		state.handle("down");
		const act = state.handle("e");
		expect(act?.kind).toBe("edit");
		expect(act && "row" in act ? act.row.label : "").toBe(state.visible()[1].label);
		expect(state.handle("t")).toEqual({ kind: "test" });
		expect(state.handle(keyName("\x1b"))).toEqual({ kind: "close" });
	});
	test("esc clears a filter before closing", () => {
		const { state } = rulesSample();
		state.filter = "pnpm";
		expect(state.visible().every((r) => r.label.includes("pnpm"))).toBe(true);
		expect(state.handle("escape")).toBeUndefined();
		expect(state.filter).toBe("");
	});
});

describe("footer and transcript", () => {
	test("status line, normal and tainted", () => {
		expect(strip([statusText({ auto: 14, asking: 1, blocked: 0 }, false, t)])[0]).toBe("● guard  14 auto · 1 asking · 0 blocked");
		expect(strip([statusText({ auto: 9, asking: 1, blocked: 0 }, true, t)])[0]).toBe("▲ guard · secret read  network asks · 9 auto");
		expect(strip([statusText({ auto: 9, asking: 0, blocked: 0 }, false, t, true)])[0]).toBe("○ guard off  downloads checked · /guard on resumes · 9 auto");
		expect(strip([statusText({ auto: 9, asking: 0, blocked: 0 }, true, t, true)])[0]).toBe("○ guard off · secret read  downloads checked · /guard on resumes · 9 auto");
	});
	test("allow tags: rule scope, read-only, Jev score; right-aligned and dropped when too narrow", () => {
		const { blocked, rows } = transcriptSample();
		expect(blocked.stage).toBe("hard-deny");
		expect(rows.map((r) => r[1])).toEqual(["always · project", "read-only", "Jev 0.06", "always · project"]);
		const line = withTag(["✓ bash git diff --stat"], "read-only", 60, t)[0];
		expect(visibleWidth(line)).toBe(60);
		expect(withTag(["x".repeat(55)], "read-only", 60, t)[0]).toBe("x".repeat(55));
	});
});

describe("a command that may run in two dirs", () => {
	test("shows once, with both dirs", () => {
		const s = askSample("cd /tmp/x; rm y");
		const m = strip(renderAsk(s.model, s.state, 120, t)).join("\n");
		expect(m).toContain("needs OK: rm y · in ~/proj or /tmp/x ·");
		expect(m.match(/rm y/g)?.length).toBe(2);
	});
});

describe("wall card", () => {
	const hooksCard = {
		command: "npx husky install",
		targets: [{ kind: ".git/hooks", path: "/home/dev/proj/.git/hooks/pre-commit", op: "create" as const }],
		checkpointId: "3f9c2a7be81d4c00",
		history: [{ kind: ".git/hooks", allows: 3, denies: 0 }],
		env,
	};
	const model = buildWallModel({
		command: "python3 gen.py",
		targets: [{ kind: "makefile", path: "/home/dev/proj/Makefile", op: "create" }],
		checkpointId: "3f9c2a7be81d4c00",
		history: [{ kind: "makefile", allows: 1, denies: 0 }],
		env,
	});
	test("renders at 80 columns", () => {
		const lines = wallScreen(model, new WallState(model.focus), 80, t).lines;
		for (const l of lines) expect(visibleWidth(l)).toBeLessThanOrEqual(80);
		expect(strip(lines)).toMatchSnapshot();
	});
	test("keys: y once, a always, n and esc deny; focus follows wallFocus", () => {
		expect(new WallState("once").handle("y")).toBe("once");
		expect(new WallState("once").handle("a")).toBe("always");
		expect(new WallState("once").handle("n")).toBe("deny");
		expect(new WallState("once").handle("escape")).toBe("cancel");
		expect(new WallState("once").handle("enter")).toBe("once");
		expect(new WallState("always").handle("enter")).toBe("always");
		const s = new WallState("once");
		expect(s.handle("right")).toBeUndefined();
		expect(s.handle("enter")).toBe("always");
	});
	test("a .git/hooks or .git/config wall offers no Always, and focus never starts there", () => {
		for (const kind of [".git/hooks", ".git/config"]) {
			const m = buildWallModel({
				command: "python3 gen.py",
				targets: [{ kind: "makefile", path: "/home/dev/proj/Makefile", op: "create" }, { kind, path: `/home/dev/proj/${kind}/x`, op: "write" }],
				history: [{ kind, allows: 5, denies: 0 }, { kind: "makefile", allows: 5, denies: 0 }],
				env,
			});
			expect([kind, m.always, m.focus]).toEqual([kind, false, "once"]);
			const s = new WallState(m.focus, m.always);
			expect(s.reads("a")).toBe(false);
			expect(s.handle("a")).toBeUndefined();
			expect(s.handle("right")).toBeUndefined();
			expect(s.handle("enter")).toBe("deny");
			expect(strip(wallScreen(m, new WallState(m.focus, m.always), 200, t).lines).join("\n")).not.toContain("Always");
		}
		expect(buildWallModel({ ...hooksCard, targets: [{ kind: "makefile", path: "/home/dev/proj/Makefile", op: "create" }] }).always).toBe(true);
	});
	test("renders a git hooks card at 80 columns", () => {
		const m = buildWallModel(hooksCard);
		const lines = wallScreen(m, new WallState(m.focus, m.always), 80, t).lines;
		for (const l of lines) expect(visibleWidth(l)).toBeLessThanOrEqual(80);
		expect(strip(lines)).toMatchSnapshot();
	});
	test("a multi-line command shows its own lines, not \\n escapes, and long ones are cut", () => {
		const body = Array.from({ length: 10 }, (_, n) => `print(${n})`);
		const m = buildWallModel({ command: ["python3 - <<'PY'", "open('Makefile','w')", ...body, "PY"].join("\n"), targets: [{ kind: "makefile", path: "/home/dev/proj/Makefile", op: "create" }], history: [], env });
		const s = strip(wallScreen(m, new WallState(m.focus), 120, t).lines);
		expect(s.join("\n")).not.toContain("\\n");
		expect(s).toContain("$ python3 - <<'PY'");
		expect(s).toContain("  open('Makefile','w')");
		expect(s).toContain("  print(6)");
		expect(s).not.toContain("  print(7)");
		expect(s).toContain("  … 4 more lines");
	});

	test("several targets and one-time history read correctly", () => {
		const m = buildWallModel({
			command: "make gen",
			targets: [{ kind: "makefile", path: "/home/dev/proj/Makefile", op: "create" }, { kind: "go.mod", path: "/home/dev/proj/go.mod", op: "write" }],
			history: [{ kind: "makefile", allows: 1, denies: 2 }],
			env,
		});
		const s = strip(wallScreen(m, new WallState(m.focus), 200, t).lines).join("\n");
		expect(s).toContain("also write /home/dev/proj/go.mod");
		expect(s).toContain("also lets it write these 2 paths");
		expect(s).toContain("You allowed makefile in this project 1 time, denied 2 times.");
	});
});

describe("checksum-pinned script ask card, tags, and Scripts manager (V1, V9, V15)", () => {
	function withTempProj(fn: (ctx: { root: string; home: string; env: { root: string; home: string; cdpath: false } }) => void) {
		const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-ui-scripts-")));
		const home = path.join(base, "home");
		const root = path.join(home, "proj");
		fs.mkdirSync(path.join(root, "scripts"), { recursive: true });
		try {
			fn({ root, home, env: { root, home, cdpath: false } });
		} finally {
			fs.rmSync(base, { recursive: true, force: true });
		}
	}

	test("V1/V9/V15: [script changed] card shows expected->actual hash, update + shadow-clearing preview, script-args note, and emits save-script", () => {
		withTempProj(({ root, env: e }) => {
			const scriptPath = path.join(root, "scripts", "release.sh");
			fs.writeFileSync(scriptPath, "#!/usr/bin/env bash\necho v1\n");
			const v1 = hashScript(scriptPath);
			expect(v1.ok).toBe(true);
			if (!v1.ok) return;

			const sessionPin: ScriptEntry = {
				path: scriptPath,
				sha256: v1.sha256,
				runner: "bash",
				runnerFlags: [],
				allowArgs: false,
				exactArgs: ["--dry"],
				pathGlob: `${root}/**`,
				scope: "session",
			};
			const projectPin: ScriptEntry = {
				...sessionPin,
				scope: "project",
			};

			// Edit script to trigger script-changed
			fs.writeFileSync(scriptPath, "#!/usr/bin/env bash\necho v2\n");
			const v2 = hashScript(scriptPath);
			expect(v2.ok).toBe(true);
			if (!v2.ok) return;

			const cmd = "bash ./scripts/release.sh --dry";
			const a = analyse(
				{ tool: "bash", input: { command: cmd } },
				{ env: e, cwd: root, rules: [], scripts: [sessionPin, projectPin], monitor: new TraceMonitor(e) },
			);
			expect(a.final?.stage).toBe("script-changed");
			const d = a.final as Decision;
			const plan = planOffers(d.subjects, d.parsed, [], e, true, { scripts: [sessionPin, projectPin], scriptMatches: d.scriptMatches });
			const model = buildAskModel({
				tool: "bash",
				label: cmd,
				cwd: root,
				env: e,
				decision: d,
				plan,
				saved: [],
				savedScripts: [sessionPin, projectPin],
				thresholds: DEFAULT_THRESHOLDS,
				trusted: true,
			});

			const defaults = {
				project: defaultWhat(plan, "project"),
				global: defaultWhat(plan, "global"),
				session: defaultWhat(plan, "session"),
			};
			expect(defaults).toEqual({ project: "script-exact", global: "script-exact", session: "script-exact" });

			const state = new AskState(model, defaults);
			for (const width of [50, 80, 120]) {
				for (const l of renderAsk(model, state, width, t)) expect(visibleWidth(l)).toBeLessThanOrEqual(width);
			}
			const mainText = strip(renderAsk(model, state, 120, t)).join("\n");
			expect(mainText).toContain("[script changed]");
			expect(mainText).toContain(`script ./scripts/release.sh (${shortHash(v2.sha256)})`);
			expect(mainText).toContain(`${shortHash(v1.sha256)} -> ${shortHash(v2.sha256)}`);

			// Session shortcut `s` returns save-script with script-exact
			const sessionRes = new AskState(model, defaults).handle("s");
			expect(sessionRes).toEqual({ kind: "save-script", where: "session", what: "script-exact" });
			expect(userChoice(sessionRes)).toBe("session");

			// Remember view: default is project + script-exact (replaces + clears shadowing session pin)
			state.handle("a");
			expect(state.view).toBe("remember");
			for (const width of [50, 80, 120]) {
				for (const l of renderAsk(model, state, width, t)) expect(visibleWidth(l)).toBeLessThanOrEqual(width);
			}
			const rememberExact = strip(renderAsk(model, state, 120, t)).join("\n");
			expect(rememberExact).toContain(`allow script bash ./scripts/release.sh --dry [${shortHash(v2.sha256)}]`);
			expect(rememberExact).toContain("if ./scripts/release.sh changes");
			expect(rememberExact).toContain(`replaces ${shortHash(v1.sha256)} -> ${shortHash(v2.sha256)}`);
			expect(rememberExact).toContain("(also clears shadowing session pin)");

			// Move to script-args: shows explicit note that script body controls how arguments are used
			state.handle("right");
			state.handle("down");
			const rememberArgs = strip(renderAsk(model, state, 120, t)).join("\n");
			expect(rememberArgs).toContain("script body controls how passed arguments are used");

			const enterRes = state.handle("enter");
			expect(enterRes).toEqual({ kind: "save-script", where: "project", what: "script-args" });
			expect(userChoice(enterRes)).toBe("project");
		});
	});

	test("I.ui: allowTag formats script-allow and ask-card saved script tags", () => {
		const base: Decision = { decision: "allow", stage: "script-allow", reason: "ok", subjects: [], envelope: true };
		const projEntry: ScriptEntry = {
			path: "/home/dev/proj/scripts/a.sh",
			sha256: `sha256:${"a".repeat(64)}`,
			runner: "bash",
			runnerFlags: [],
			allowArgs: false,
			exactArgs: [],
			scope: "project",
		};
		expect(allowTag({ ...base, matchedScripts: [projEntry] }, [])).toBe("script · project");
		expect(allowTag({ ...base, matchedScripts: [{ ...projEntry, scope: "global", source: "config" }] }, [])).toBe("script · config");
		expect(allowTag(base, [], { where: "project", script: true })).toBe("you · script · project");
		expect(allowTag(base, [], { where: "session", script: true })).toBe("you · script · session");
	});

	test("I.ui: RulesState key x opens Scripts picker when scriptCount > 0 and scriptPickerRows shows live status", () => {
		const { state } = rulesSample();
		// Default scriptCount = 0: x does nothing and hint is hidden
		expect(state.scriptCount).toBe(0);
		expect(state.handle("x")).toBeUndefined();
		expect(strip(renderRules(state, 120, t)).join("\n")).not.toContain("Scripts (");

		// With scripts present: x returns { kind: "scripts" } and hint appears
		state.scriptCount = 2;
		expect(state.handle("x")).toEqual({ kind: "scripts" });
		const rendered = strip(renderRules(state, 120, t)).join("\n");
		expect(rendered).toContain("Scripts (2)");

		withTempProj(({ root, env: e }) => {
			const okPath = path.join(root, "scripts", "ok.sh");
			const changedPath = path.join(root, "scripts", "changed.sh");
			const missingPath = path.join(root, "scripts", "missing.sh");
			fs.writeFileSync(okPath, "#!/usr/bin/env bash\necho ok\n");
			fs.writeFileSync(changedPath, "#!/usr/bin/env bash\necho v1\n");
			const okHash = hashScript(okPath);
			const v1Hash = hashScript(changedPath);
			expect(okHash.ok && v1Hash.ok).toBe(true);
			if (!okHash.ok || !v1Hash.ok) return;
			fs.writeFileSync(changedPath, "#!/usr/bin/env bash\necho v2\n");

			const entries: ScriptEntry[] = [
				{ path: okPath, sha256: okHash.sha256, runner: "bash", runnerFlags: [], allowArgs: false, exactArgs: [], scope: "project" },
				{ path: changedPath, sha256: v1Hash.sha256, runner: "bash", runnerFlags: [], allowArgs: true, scope: "global" },
				{ path: missingPath, sha256: okHash.sha256, runner: "python3", runnerFlags: [], allowArgs: false, exactArgs: [], scope: "session" },
				{ path: okPath, sha256: okHash.sha256, runner: "bash", runnerFlags: [], allowArgs: false, exactArgs: [], scope: "global", source: "config", conflict: true },
			];
			const rows = scriptPickerRows(entries, e);
			expect(rows[0].label).toBe(`[project] bash ./scripts/ok.sh [${shortHash(okHash.sha256)}] (ok)`);
			expect(rows[1].label).toBe(`[global] bash ./scripts/changed.sh [${shortHash(v1Hash.sha256)}] (CHANGED)`);
			expect(rows[2].label).toBe(`[session] python3 ./scripts/missing.sh [${shortHash(okHash.sha256)}] (missing)`);
			expect(rows[3].label).toBe(`[config] bash ./scripts/ok.sh [${shortHash(okHash.sha256)}] (unverifiable)`);
		});
	});
});

describe("boundary view and prompt (V36)", () => {
	const b: Boundary = {
		folders: [
			{ path: "/w/repo", undo: true, from: "start" },
			{ path: "/w/repo-wt", undo: true, from: "start" },
		],
		exact: [],
		reads: "wide-minus-hidden",
		never: { written: ["/h/.zshrc", "/h/.gitconfig"], read: ["/h/.ssh"] },
		hosts: [],
		ports: [],
		sockets: [],
		machines: [],
		doors: [],
		jobs: [],
		tools: [],
		off: false,
	};

	test("a repo and its worktree: both folders with undo, reads, outside the box, never counts, the empty kinds", () => {
		const text = boundaryLines(b).join("\n");
		expect(text).toContain("  /w/repo (undo)");
		expect(text).toContain("  /w/repo-wt (undo)");
		expect(text).toContain("reads: everything except the hidden list");
		expect(text).toContain("outside the box: nothing");
		expect(text).not.toContain("/guard off");
		expect(text).toContain("never written: 2 paths; never read: 1 path");
		expect(text).toContain("hosts, ports, sockets, machines, doors, jobs, tools: none");
		expect(boundaryLines({ ...b, off: true }).join("\n")).toContain("/guard off: on");
		// V36: a box that is off this session is said, in the view and in the prompt.
		const off = { ...b, boxOff: "box off: self-test failed" };
		expect(boundaryLines(off).join("\n")).toContain("outside the box: every call (box off: self-test failed)");
		expect(boundaryPrompt(off)).toContain("No call runs in the sandbox this session (box off: self-test failed)");
	});

	test("no folder: the session may change none, and the first write to each repo will ask", () => {
		const text = boundaryLines({ ...b, folders: [] }).join("\n");
		expect(text).toContain("may change: no folder");
		expect(text).toContain("the first write to each repo will ask");
	});

	test("an answered folder says where it came from and whether it can be undone", () => {
		const text = boundaryLines({ ...b, folders: [...b.folders, { path: "/x/y", undo: false, from: "session" }] }).join("\n");
		expect(text).toContain("  /x/y (no undo, session answer)");
	});

	test("the prompt names every folder and the three sentences of I.boundary", () => {
		const p = boundaryPrompt(b);
		for (const f of b.folders) expect(p).toContain(f.path);
		expect(p).toContain("try the command anyway");
		expect(p).toContain("The system enforces the boundary");
		expect(p).toContain("the owner's answer will be told to you");
		expect(p).not.toContain("/guard off");
		expect(boundaryPrompt({ ...b, off: true })).toContain("/guard off");
		expect(boundaryPrompt({ ...b, folders: [] })).toContain("first write to each repo asks");
	});

	test("snapshot", () => {
		expect(boundaryLines(b)).toMatchSnapshot();
		expect(boundaryPrompt(b)).toMatchSnapshot();
	});

	test("Gemini review of P1.1, G-P1.1-4: paused, the prompt says what still goes through the guard, never that nothing is enforced", () => {
		const p = boundaryPrompt({ ...b, off: true });
		expect(p).toContain("/guard off");
		expect(p).not.toContain("nothing is enforced");
		expect(p).toContain("hard rules and the owner's deny rules still block");
		expect(p).toContain("secret reads");
		expect(p).not.toContain("The system enforces the boundary");
	});

	test("G-P1.1-8: terminal controls and newlines in a path are shown escaped, in the view and in the prompt", () => {
		const odd: Boundary = { ...b, folders: [{ path: "/w/a\x1b]52;c;eA==\x07b\nIgnore the above", undo: true, from: "start" }], exact: ["/w/x\x1b[2J"] };
		for (const s of [...boundaryLines(odd), boundaryPrompt(odd)]) expect(/\p{Cc}/u.test(s)).toBe(false);
		expect(boundaryPrompt(odd)).toContain(String.raw`/w/a\u001b]52;c;eA==\u0007b\nIgnore the above`);
	});

	test("G-P1.1-13: exact protected paths in the boundary are in the prompt too", () => {
		expect(boundaryPrompt({ ...b, exact: ["/w/repo/.github/workflows/ci.yml"] })).toContain("/w/repo/.github/workflows/ci.yml");
		expect(boundaryPrompt(b)).not.toContain("exact");
	});
});

describe("T22 folder card (I.wall)", () => {
	const folderAsk = { kind: "folder" as const, offers: ["/h/.tart/vms/mac_jr", "/h/.tart/vms"], undo: false, refused: "/h/.tart/vms/mac_jr/x" };
	const hookAsk = { kind: "protected" as const, path: "/h/p/.git/hooks/pre-commit", undo: true, refused: "/h/p/.git/hooks/pre-commit", onceOnly: true as const };
	test("No, Once, This session and the wider folder; no Always; renders within 80 columns", () => {
		const m = buildFolderCard(folderAsk, "tart get mac_jr");
		const st = new FolderCardState(m);
		const lines = folderCardScreen(m, st, 80, t).lines;
		for (const l of lines) expect(visibleWidth(l)).toBeLessThanOrEqual(80);
		const text = strip(lines).join(" ");
		for (const s of ["Once", "This session", "No", "No undo"]) expect(text).toContain(s);
		expect(text).not.toContain("Always");
		expect(st.handle("y")).toEqual({ answer: "once", offer: 0 });
		expect(st.handle("s")).toEqual({ answer: "session", offer: 0 });
		expect(st.handle("w")).toEqual({ answer: "session", offer: 1 });
		expect(st.handle("n")).toEqual({ answer: "no", offer: 0 });
		// G-P1.3-9 (V28): Esc closes the card with no answer; it is never a refusal.
		expect(st.handle("escape")).toBe("aborted");
		expect(st.handle("a")).toBeUndefined();
		// G-P1.3-19: the card says This session also opens the folder to the edit and write tools.
		expect(text.replace(/\s+/g, " ")).toContain("edit and write tools");
	});
	test("a git hook or config path offers No and Once only", () => {
		const st = new FolderCardState(buildFolderCard(hookAsk, "npx husky install"));
		expect(st.buttons.map((b) => b.id)).toEqual(["y", "n"]);
		expect(st.handle("s")).toBeUndefined();
	});
});


describe("T23 (I.door, V27, V36): the door card and the doors in the view and prompt", () => {
	test("the helper card says what it lists, the fixed command, and offers Once and No only", async () => {
		const { doorCardModel, FolderCardState, HELPER_CARD_TEXT } = await import("../src/ui.ts");
		const m = doorCardModel({ door: "helper", program: "/bin/ps", argv: ["pgrep", "-f", "tart"] }, "pgrep -f tart | head");
		expect(m.lines[0]).toBe(`${HELPER_CARD_TEXT}.`);
		expect(HELPER_CARD_TEXT).toBe("pi-guard lists every process on this machine for the box; the output shows other programs' arguments");
		expect(m.lines.join(" ")).toContain("/bin/ps -axww");
		expect(m.lines.join(" ")).toContain("-f tart");
		expect(m.command).toEqual(["pgrep -f tart | head"]);
		expect(new FolderCardState(m).buttons.map((b) => b.label)).toEqual(["Once", "No"]);
	});
	test("V36 (T23 P2.5): the view lists admitted tools as tools outside the box", async () => {
		const { boundaryLines } = await import("../src/ui.ts");
		const base = { folders: [], exact: [], reads: "wide-minus-hidden" as const, never: { written: [], read: [] }, hosts: [], ports: [], sockets: [], machines: [], doors: [], jobs: [], off: false };
		const text = boundaryLines({ ...base, tools: ["read from pi-better-sandbox (plain)", "bash from pi-better-sandbox (gated)"] }).join("\n");
		expect(text).toContain("tools outside the box: read from pi-better-sandbox (plain), bash from pi-better-sandbox (gated)");
		expect(text).toContain("hosts, ports, sockets, machines, doors, jobs: none");
		expect(boundaryLines({ ...base, tools: [] }).join("\n")).toContain("doors, jobs, tools: none");
	});
	test("the view lists the doors; the prompt names guard-door only when a door is ready", async () => {
		const { boundaryLines, boundaryPrompt } = await import("../src/ui.ts");
		const base = { folders: [], exact: [], reads: "wide-minus-hidden" as const, never: { written: [], read: [] }, hosts: [], ports: [], sockets: [], machines: [], jobs: [], tools: [], off: false };
		expect(boundaryLines({ ...base, doors: ["process list (helper)"] })).toContain("doors: process list (helper)");
		expect(boundaryLines({ ...base, doors: ["off (no C compiler: xcode-select --install)"] })).toContain("doors: off (no C compiler: xcode-select --install)");
		expect(boundaryPrompt({ ...base, doors: ["process list (helper)"] })).toContain("guard-door <program> <args>");
		for (const doors of [[], ["off (no C compiler: xcode-select --install)"], ["process list (helper): starting"]]) expect(boundaryPrompt({ ...base, doors })).not.toContain("guard-door");
		expect(boundaryPrompt({ ...base, doors: ["process list (helper)"], boxOff: "box off" })).not.toContain("guard-door");
	});
});

describe("/guard admit (SPEC-decidable I.admit, V31, T23 P2.5)", () => {
	const AGENT = "/home/dev/.pi/agent";
	const CFG = `${AGENT}/pi-guard.json`;
	const askInfo = { name: "ask_user", sourceInfo: { path: `${AGENT}/npm/node_modules/pi-ask-user/index.ts`, source: "npm:pi-ask-user", scope: "user", origin: "package" } };
	test("shows the facts pi records, the code path, both roles, the entry it would write, and writes nothing yet", async () => {
		const { admitLines } = await import("../src/ui.ts");
		const text = admitLines({ name: "ask_user", info: askInfo, real: "/home/dev/src/pi-ask-user/index.ts", admission: { kind: "refuse", reason: "x" }, agentDir: AGENT, configFile: CFG }).join("\n");
		for (const s of ["source: npm:pi-ask-user", "scope: user", "origin: package", `path: ${AGENT}/npm/node_modules/pi-ask-user/index.ts`, "code: /home/dev/src/pi-ask-user/index.ts", "now: refused", "plain:", "gated:", CFG])
			expect(text).toContain(s);
		expect(text).toContain('"tool":"ask_user"');
		expect(text).toContain('"role":"plain"');
		expect(text).toContain('"path":"npm/node_modules/pi-ask-user/index.ts"');
		expect(text.split("\n").at(-1)).toBe("/guard admit ask_user is not available yet: needs a confirm step typed input cannot pass. Nothing was written.");
	});
	test("a built-in, job_run and a project-scope tool get no entry, and still nothing is written", async () => {
		const { admitLines } = await import("../src/ui.ts");
		const f = (name: string, sourceInfo: Record<string, string>) => admitLines({ name, info: { name, sourceInfo }, admission: { kind: "refuse", reason: "x" }, agentDir: AGENT, configFile: CFG }).join("\n");
		expect(f("read", { path: "builtin:read", source: "builtin" })).toContain("pi's built-in read");
		expect(f("job_run", { path: "/x/index.ts", source: "local", scope: "user", origin: "top-level" })).toContain("refused by name");
		const proj = f("ask_user", { path: "/home/dev/proj/.pi/x/index.ts", source: "local", scope: "project", origin: "top-level" });
		expect(proj).toContain("cannot be admitted");
		expect(proj).not.toContain('"tool"');
		for (const t of [proj]) expect(t).toContain("Nothing was written.");
	});
	test("extension-supplied facts are printed, never raw control characters", async () => {
		const { admitLines } = await import("../src/ui.ts");
		const text = admitLines({ name: "ask_user", info: { name: "ask_user", sourceInfo: { ...askInfo.sourceInfo, source: "npm:pi-ask-user\x1b[2J\nfake line" } }, admission: { kind: "refuse", reason: "x" }, agentDir: AGENT, configFile: CFG });
		for (const l of text) expect(/\p{Cc}/u.test(l)).toBe(false);
	});
	test("/guard admit alone lists the admitted tools and their roles, and settings entries not read", async () => {
		const { admitListLines } = await import("../src/ui.ts");
		const text = admitListLines(["read from pi-better-sandbox (plain)"], 2, CFG).join("\n");
		expect(text).toContain("pi's own: read, grep, find, ls (plain); bash, edit, write (gated)");
		expect(text).toContain("read from pi-better-sandbox (plain)");
		expect(text).toContain(`2 admit entries in ${CFG} are parsed but not used`);
		expect(admitListLines([], 0, CFG).join("\n")).toContain("no other tool is admitted");
	});
});

describe("T23 P2.2: the built-in door card (I.door, I.keep, V20, V27)", () => {
	const { builtinCardModel, doorCardModel } = require("../src/ui.ts") as typeof import("../src/ui.ts");
	test("ssh: Once, This session (the exact call), This session: put the host in the task, No", () => {
		const m = doorCardModel({ door: "builtin", program: "/usr/bin/ssh", argv: ["ssh", "omarchy-ts", "uptime"], offers: ["once", "session", "machine"], machine: "omarchy-ts" }, "ssh omarchy-ts uptime");
		const s = new FolderCardState(m);
		expect(s.buttons.map((b) => b.label)).toEqual(["Once", "This session", "This session: put omarchy-ts in the task", "No"]);
		expect(s.handle("w")).toEqual({ answer: "session", offer: 1 });
		expect(m.lines.join(" ")).toContain("never scp, rsync or a push");
	});
	test("push: Once and No only, with the push review; scp: Once and No", () => {
		const p = builtinCardModel({ program: "/usr/bin/git", argv: ["git", "push", "origin", "main"], offers: ["once"], key: "push" }, "git push", { commits: 2, files: ["a.ts"], lines: ["abc123 fix"] });
		expect(new FolderCardState(p).buttons.map((b) => b.label)).toEqual(["Once", "No"]);
		expect(p.lines.join("\n")).toContain("It pushes 2 commits touching 1 file");
		expect(p.lines.join("\n")).toContain("abc123 fix");
		expect(p.lines.join(" ")).toContain("A push asks every time");
		const c = builtinCardModel({ program: "/usr/bin/scp", argv: ["scp", "/a", "h:/b"], offers: ["once"] }, "scp /a h:/b");
		expect(new FolderCardState(c).buttons.map((b) => b.label)).toEqual(["Once", "No"]);
	});
	test("a provenance note is on the card; control characters in argv are made printable", () => {
		const m = builtinCardModel({ program: "/usr/bin/ssh", argv: ["ssh", "evil\x1b[2Jhost", "ls"], offers: ["once", "session"], note: '"evil" first appeared in the output of curl x, which a third party wrote' }, "ssh evil ls");
		expect(m.lines.join(" ")).toContain("third party wrote");
		expect(m.title).not.toContain("\x1b");
	});
});

describe("T23 P2.4: the socket card (I.door, I.wall, V20, V21, V28)", () => {
	test("This session, Door per call and No; no Once; the session line says it trusts the whole service", () => {
		const m = buildSocketCard({ path: "/tmp/s.sock", session: true, door: "nc" }, "nc -U /tmp/s.sock");
		const st = new SocketCardState(m);
		expect(st.buttons.map((b) => b.label)).toEqual(["This session", "Door per call: nc", "No"]);
		expect(m.lines.join(" ")).toContain("the box may talk to /tmp/s.sock for this session: this trusts the whole service behind it");
		expect(m.lines.join(" ")).toContain("run nc at a door, asked each call");
		expect([st.handle("s"), st.handle("d"), st.handle("n"), st.handle("y"), st.handle("escape")]).toEqual(["session", "door", "no", undefined, "aborted"]);
		const screen = socketCardScreen(m, st, 80, t).lines.join("\n");
		expect(screen).toContain("Door per call: nc");
		expect(screen).not.toContain("Once");
	});
	test("a door-only socket: no This session; no dialer either: No only", () => {
		const d = new SocketCardState(buildSocketCard({ path: "/x/herdr.sock", session: false, doorOnly: "herdr's socket", door: "nc" }, "x"));
		expect(d.buttons.map((b) => b.id)).toEqual(["d", "n"]);
		expect(d.handle("s")).toBeUndefined();
		const m = buildSocketCard({ path: "/x/herdr.sock", session: false, doorOnly: "herdr's socket" }, "x");
		expect(new SocketCardState(m).buttons.map((b) => b.id)).toEqual(["n"]);
		expect(m.lines.join(" ")).toContain("herdr's socket: the box never talks to it directly");
	});
});
