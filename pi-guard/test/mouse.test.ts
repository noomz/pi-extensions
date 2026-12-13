import { describe, expect, test } from "bun:test";
import { visibleWidth } from "@earendil-works/pi-tui";
import { ansiTheme as t, mainSample, rmSample, rulesSample, taintSample } from "../bench/ui-samples.ts";
import { askScreen, renderAsk, renderRules, type Screen, rulesScreen } from "../src/ui.ts";

const plain = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, "");

/** The text in cells [x0, x1) of an ANSI line. */
function slice(line: string, x0: number, x1: number): string {
	let col = 0;
	let out = "";
	for (const ch of plain(line)) {
		const w = visibleWidth(ch);
		if (col >= x0 && col + w <= x1) out += ch;
		col += w;
	}
	return out;
}

const KEYS: Record<string, string> = {
	s: "s  This session",
	a: "a  Always…",
	n: "n  Deny",
	u: "u  Clear mark",
	enter: "⏎  Save & allow",
	escape: "esc",
	m: "m  Move scope",
	t: "t  Test a command",
	"/": "/  Filter",
	o: "o  Open file",
};

function screens(): Record<string, (w: number) => Screen> {
	const main = mainSample();
	const remember = mainSample();
	remember.state.handle("a");
	const details = mainSample();
	details.state.handle("e");
	const rm = rmSample();
	const taint = taintSample();
	const rules = rulesSample();
	return {
		main: (w) => askScreen(main.model, main.state, w, t),
		remember: (w) => askScreen(remember.model, remember.state, w, t),
		details: (w) => askScreen(details.model, details.state, w, t),
		rmOnce: (w) => askScreen(rm.model, rm.state, w, t),
		tainted: (w) => askScreen(taint.model, taint.state, w, t),
		rules: (w) => rulesScreen(rules.state, w, t),
	};
}

describe("click regions", () => {
	for (const [name, screen] of Object.entries(screens())) {
		for (const width of [50, 80, 120]) {
			test(`${name} @ ${width}: each region covers its own label, inside the width, no overlaps`, () => {
				const { lines, regions } = screen(width);
				expect(regions.length).toBeGreaterThan(0);
				for (const r of regions) {
					expect(r.row).toBeGreaterThanOrEqual(0);
					expect(r.row).toBeLessThan(lines.length);
					expect(r.x0).toBeGreaterThanOrEqual(0);
					expect(r.x1).toBeGreaterThan(r.x0);
					expect(r.x1).toBeLessThanOrEqual(width);
					const text = slice(lines[r.row], r.x0, r.x1).trim();
					if (r.key === "y") expect(text).toMatch(/^⏎ y {2}(Allow|Push) once$/);
					else if (r.key === "e") expect(["e  Details", "e  Edit", "e to close"]).toContain(text);
					else if (r.key === "d") expect(["d  Show diff", "d  Delete"]).toContain(text);
					else if (r.key === "escape") expect(["esc  back", "esc  close"]).toContain(text);
					else if (r.key.startsWith("where:") || r.key.startsWith("what:")) expect(text).toMatch(/^(▸ )?[●○] \S/);
					else if (r.key.startsWith("row:")) expect(text).toMatch(/^(▸ )?(allow|deny|ask)\s/);
					else if (r.key.startsWith("tab:")) expect(text).toMatch(new RegExp(`^${r.key.slice(4)} \\d+$`));
					else expect(text).toBe(KEYS[r.key]);
				}
				for (const [i, a] of regions.entries())
					for (const b of regions.slice(i + 1)) if (a.row === b.row) expect(a.x1 <= b.x0 || b.x1 <= a.x0).toBe(true);
			});
		}
	}

	test("the string API is the screen's lines (snapshots unchanged)", () => {
		const { model, state } = mainSample();
		expect(renderAsk(model, state, 80, t)).toEqual(askScreen(model, state, 80, t).lines);
		const r = rulesSample();
		expect(renderRules(r.state, 80, t)).toEqual(rulesScreen(r.state, 80, t).lines);
	});

	test("a wrapped key row puts later keys on the next line", () => {
		const { model, state } = mainSample();
		const { regions } = askScreen(model, state, 54, t);
		const row = (k: string) => regions.find((r) => r.key === k)?.row ?? -1;
		expect(row("n")).toBeGreaterThan(row("y"));
		expect(regions.find((r) => r.key === "n")?.x0).toBe(0);
		const wide = askScreen(model, state, 120, t).regions;
		expect(new Set(wide.map((r) => r.row)).size).toBe(1);
	});

	test("every hint on the main card, every picker row, every rules row and tab is clickable", () => {
		const s = screens();
		expect(s.main(80).regions.map((r) => r.key)).toEqual(["y", "s", "a", "n", "e"]);
		expect(s.tainted(80).regions.map((r) => r.key)).toEqual(["y", "d", "n", "u", "e"]);
		const rem = s.remember(80).regions.map((r) => r.key);
		expect(rem).toEqual(expect.arrayContaining(["where:0", "where:1", "where:2", "what:0", "enter", "escape"]));
		const rules = rulesSample();
		const keys = rulesScreen(rules.state, 120, t).regions.map((r) => r.key);
		expect(keys).toEqual(expect.arrayContaining(["tab:all", "tab:project", "tab:global", "tab:session", "e", "m", "d", "t", "/", "o", "escape"]));
		expect(keys.filter((k) => k.startsWith("row:")).length).toBe(rules.state.visible().length);
	});

	test("hover restyles only the hovered item and keeps the width", () => {
		const { model, state } = mainSample();
		const before = askScreen(model, state, 80, t);
		state.hover = "s";
		const after = askScreen(model, state, 80, t);
		expect(after.lines.map(plain)).toEqual(before.lines.map(plain));
		expect(after.regions).toEqual(before.regions);
		const row = after.regions[1].row;
		expect(after.lines[row]).not.toBe(before.lines[row]);
		expect(after.lines.filter((l, i) => l !== before.lines[i]).length).toBe(1);
	});
});

describe("click semantics", () => {
	test("Always… picker: a click selects a row, a click on the selected row saves", () => {
		const { state } = mainSample();
		state.handle("a");
		expect(state.click("where:2")).toBeUndefined();
		expect(state.selected()?.where).toBe("session");
		expect(state.click("what:0")).toEqual({ kind: "save", where: "session", what: "exact" });
		const other = mainSample().state;
		other.handle("a");
		other.click("where:1");
		expect(other.click("enter")).toEqual({ kind: "save", where: "global", what: "exact" });
	});
	test("picker rows do nothing outside the Always… step; keys pass through", () => {
		const { state } = mainSample();
		expect(state.click("where:1")).toBeUndefined();
		expect(state.click("n")).toEqual({ kind: "deny" });
	});
	test("rules: click selects a row, double click edits it, tabs switch scope", () => {
		const { state } = rulesSample();
		expect(state.click("row:2", 1)).toBeUndefined();
		expect(state.sel).toBe(2);
		const act = state.click("row:2", 2);
		expect(act?.kind).toBe("edit");
		expect(act && "row" in act ? act.row : undefined).toBe(state.visible()[2]);
		expect(state.click("tab:session", 1)).toBeUndefined();
		expect(state.tab).toBe("session");
		expect(state.sel).toBe(0);
		expect(state.click("escape", 1)).toEqual({ kind: "close" });
	});
});
