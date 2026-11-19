import { describe, expect, test } from "bun:test";
import { visibleWidth } from "@earendil-works/pi-tui";
import { ansiTheme as t, askSample, env, mainSample, rmSample, rulesSample, taintSample, transcriptSample } from "../bench/ui-samples.ts";
import { parseRule, type Rule } from "../src/rules.ts";
import { KEY_GUARD_MS, KeyGuard, keyName, renderAsk, renderRules, renderTranscript, statusText, withTag } from "../src/ui.ts";

const strip = (lines: string[]) => lines.map((l) => l.replace(/\x1b\[[0-9;]*m/g, ""));

function screens() {
	const main = mainSample();
	const remember = mainSample();
	remember.state.handle("a");
	const details = mainSample();
	details.state.handle("e");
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
		expect(m).toContain(" ⏎ y  Allow once     s  This session    a  Always…    n  Deny    e  Details");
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
	test("tainted: warning header, chip, file + steps, paused rule, diff, keys", () => {
		const r = text(s.tainted(120));
		expect(r).toContain("wants to send data out");
		expect(r).toContain("[after secret read]");
		expect(r).toContain("This session read .env.production 2 steps ago");
		expect(r).toContain("rule is paused");
		expect(r).toContain("diff to push: 1 commit · deploy/config.ts · no secret values found in the diff");
		expect(r).toContain(" ⏎ y  Push once     d  Show diff    n  Deny    u  Clear mark");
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

describe("ask card lead for commands on a host", () => {
	const HOST = "admin@192.168.64.6";
	const lsLocal = parseRule("ls *", env).rule as Rule;
	const card = (command: string, rules: Rule[]) => {
		const { model, state } = askSample(command, { rules });
		return strip(renderAsk(model, state, 160, t)).join("\n");
	};
	test("one host, no rule on it: the lead names the host, not a local rule", () => {
		const c = card(`ssh -o BatchMode=yes ${HOST} "ls -a /tmp/x; ls /Library/x; swift test --help | grep -A2 build-system"`, [lsLocal]);
		expect(c).toContain(`No rule covers commands on ${HOST}.`);
		expect(c).not.toContain("Your rule");
	});
	test("several hosts: the lead names each", () => {
		expect(card(`ssh ${HOST} swift build && ssh mbp14 swift build`, [lsLocal])).toContain(`No rule covers commands on ${HOST} or mbp14.`);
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

describe("ask card keys", () => {
	test("enter / y allow once; n / esc deny", () => {
		for (const k of ["\r", "y"]) expect(mainSample().state.handle(keyName(k))).toEqual({ kind: "once" });
		for (const k of ["n", "\x1b"]) expect(mainSample().state.handle(keyName(k))).toEqual({ kind: "deny" });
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
		const { model, state } = askSample("rsync -a out/ admin@192.168.64.6:/tmp/x/ && ssh -T admin@192.168.64.6 ls", { taint: true });
		expect(model.tainted).toBe(true);
		expect(strip(renderAsk(model, state, 140, t)).join("\n")).toContain("admin@192.168.64.6 this session");
		expect(state.handle("s")).toEqual({ kind: "egress", host: "admin@192.168.64.6" });
	});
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
