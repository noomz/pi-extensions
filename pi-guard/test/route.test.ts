import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { OUTSIDE_ROOT_KEEPS_CARD, outsideReason } from "../src/box/boxable.ts";
import { analyse, type Call, type Decision, prepare, type Stage } from "../src/decide.ts";
import type { Env } from "../src/effects.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { bashRoute, lifecycleOf, type Outside, type RouteInput } from "../src/route.ts";
import { parseRule, type Rule } from "../src/rules.ts";
import type { ScriptEntry, ScriptMatch } from "../src/scripts.ts";

/** SPEC-decidable V26: lifecycle effects belong to the request, not to the stage that allowed it. */
const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "route-")));
const env: Env = { root, home: path.join(root, "home"), cdpath: false };
const bash = (c: string): Call => ({ tool: "bash", input: { command: c } });
const rules = (...texts: string[]) => texts.map((t) => parseRule(t, env).rule as Rule);
const decided = (c: string, rs: Rule[] = []): Decision => {
	const a = analyse(bash(c), { env, cwd: root, rules: rs, monitor: new TraceMonitor(env) });
	return (a.final ?? a.pending) as Decision;
};
const STAGES: Decision["stage"][] = ["builtin", "rule", "jev", "fallback", "script-allow", "folder-trust", "monitor", "provenance"];

describe("lifecycleOf", () => {
	test("is the same whichever stage allowed the request", () => {
		for (const [c, rs] of [["ls", []], ["npm test", rules("npm test")], ["python3 x.py > out.txt", []], ["echo hi > /tmp/a", []]] as [string, Rule[]][]) {
			const d = decided(c, rs);
			const want = lifecycleOf(d, env);
			for (const stage of STAGES) expect(lifecycleOf({ ...d, stage, decision: "allow" }, env)).toEqual(want);
		}
	});
	test("a pinned script is active when a card or the box allowed its request, not only on script-allow", () => {
		const entry = { path: path.join(root, "build.sh"), runner: null, sha256: `sha256:${"0".repeat(64)}` } as unknown as ScriptEntry;
		const sm = { status: "allow", entry } as unknown as ScriptMatch;
		const d = { ...decided("./build.sh && curl https://x.dev"), scriptMatches: [sm, { status: "none" } as ScriptMatch] };
		for (const stage of ["fallback", "jev", "script-allow"] as const) expect(lifecycleOf({ ...d, stage, decision: "allow" }, env).activeScripts).toEqual([entry]);
	});
	test("cardFree only when every subject is built-in or folder covered: a saved rule never makes a request card-free", () => {
		expect(lifecycleOf(decided("ls"), env).cardFree).toBe(true);
		expect(lifecycleOf(decided("npm test", rules("npm test")), env).cardFree).toBe(false);
		expect(lifecycleOf(decided("python3 x.py"), env).cardFree).toBe(false);
	});
	test("home build caches are never writable in the box", () => {
		for (const stage of STAGES) expect(lifecycleOf({ ...decided("python3 x.py"), stage }, env).caches).toBe(false);
	});
});

describe("lifecycleOf in the env analyse() used", () => {
	const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "route-trust-")));
	const notes = path.join(base, "home", "notes");
	fs.mkdirSync(path.join(base, "proj"), { recursive: true });
	fs.mkdirSync(notes, { recursive: true });
	const trusting: Env = { root: path.join(base, "proj"), home: path.join(base, "home"), cdpath: false, trustedDirs: () => [{ path: notes }] };
	const d: Decision = { decision: "allow", stage: "folder-trust", reason: "", subjects: [{ tool: "write", path: path.join(notes, "a.md") }], envelope: true };
	test("a write in a trusted folder is card-free only while folder trust applies (monitor.fileTrustEnv)", () => {
		expect(lifecycleOf(d, trusting).cardFree).toBe(true);
		expect(lifecycleOf(d, { ...trusting, fileTrustDisabled: true, trustedDirs: undefined }).cardFree).toBe(false);
	});
});

describe("bashRoute (T22, V34)", () => {
	const base: RouteInput = { decision: "allow", stage: "rule", forcedAsk: false, hasUI: true, approved: false, outside: undefined, walled: false, backend: "seatbelt", paused: false, configured: true, enabled: true, job: false };
	const at = (o: Partial<RouteInput>) => bashRoute({ ...base, ...o });
	const ALLOWING: Stage[] = ["rule", "builtin", "jev", "fallback", "script-allow", "folder-trust", "host-trust"];
	const OUTSIDE: Outside[] = ["net", "remote", "host-only", "publish"];
	test("an allow from any stage, with no outside reason, is boxed", () => {
		for (const stage of ALLOWING) expect(at({ stage })).toBe("box");
	});
	test("an allow that needs the network, another host, a host program or a publish keeps the aeb7e07 route (G2)", () => {
		for (const stage of ALLOWING) for (const outside of OUTSIDE) expect(at({ stage, outside })).toBe("legacy");
	});
	test("a call that hit a wall before, or is related to one, keeps the aeb7e07 route: no box, wall, box loop (G17)", () => {
		for (const decision of ["allow", "ask"] as const) for (const stage of ["rule", "fallback", "jev"] as Stage[]) expect(at({ decision, stage, walled: true })).toBe("legacy");
	});
	test("a classifier ask is boxed", () => {
		for (const stage of ["fallback", "jev"] as Stage[]) expect(at({ decision: "ask", stage })).toBe("box");
	});
	test("a carded ask (saved ask rule, service verb, provenance, script-changed) is a card, and its yes runs boxed (G2, Open question 2)", () => {
		const carded: Partial<RouteInput>[] = [{ stage: "fallback", forcedAsk: true }, { stage: "jev", forcedAsk: true }, { stage: "provenance" }, { stage: "script-changed", forcedAsk: true }];
		for (const c of carded) {
			expect(at({ decision: "ask", ...c })).toBe("card");
			expect(at({ decision: "ask", ...c, approved: true })).toBe("box");
			for (const outside of OUTSIDE) expect(at({ decision: "ask", ...c, approved: true, outside })).toBe("legacy");
		}
	});
	test("a monitor verdict is a card with a UI and a block without one (G2)", () => {
		expect(at({ decision: "deny", stage: "monitor" })).toBe("card");
		expect(at({ decision: "deny", stage: "monitor", hasUI: false })).toBe("block");
	});
	test("hard rules, unsupervised jobs, deny rules and any other deny are blocked (G2)", () => {
		for (const stage of ["hard-deny", "unsupervised", "deny-rule", "jev", "fallback"] as Stage[]) {
			expect(at({ decision: "deny", stage })).toBe("block");
			expect(at({ decision: "deny", stage, outside: "net" })).toBe("block");
		}
	});
	test("Linux, no backend, /guard off, sandbox unset or a box that does not work keep the aeb7e07 route for every verdict (G21)", () => {
		const off: Partial<RouteInput>[] = [{ backend: "bwrap" }, { backend: undefined }, { backend: "fake" }, { paused: true }, { configured: false }, { enabled: false }];
		for (const o of off)
			for (const v of [{ decision: "allow" }, { decision: "ask", stage: "fallback" }, { decision: "ask", stage: "fallback", forcedAsk: true }, { decision: "deny", stage: "monitor" }, { decision: "deny", stage: "hard-deny" }] as Partial<RouteInput>[])
				expect(at({ ...v, ...o })).toBe("legacy");
	});
});

describe("outsideReason (T22, V34)", () => {
	const cases: [string, Outside][] = [
		["ls", undefined],
		["mkdir -p x", undefined],
		["curl -sI https://example.com", "net"],
		["ssh h ls", "remote"],
		["ps aux", "host-only"],
		["git push", "net"],
		["npm run publish", "publish"],
	];
	test.each(cases)("%s", (c, want) => {
		const call = bash(c);
		const deps = { env, cwd: root, rules: [], monitor: new TraceMonitor(env) };
		const a = analyse(call, deps);
		expect(outsideReason((a.final ?? a.pending) as Decision, prepare(call, deps), env, root)).toBe(want);
	});
	test("Open question 16 follows give-up 1: a classifier ask outside the project has no outside reason", () => {
		expect(OUTSIDE_ROOT_KEEPS_CARD).toBe(false);
		const call = bash("python3 x.py");
		const deps = { env, cwd: "/", rules: [], monitor: new TraceMonitor(env) };
		const a = analyse(call, deps);
		expect(outsideReason((a.final ?? a.pending) as Decision, prepare(call, deps), env, "/")).toBeUndefined();
	});
});


describe("T23 (D5, V34): a command a ready door serves is no reason to leave the box", () => {
	test("ps and pgrep are host-only without doors and served with them; herdr stays host-only", async () => {
		const { outsideReason } = await import("../src/box/boxable.ts");
		const { prepare } = await import("../src/decide.ts");
		const { HELPER_PROGRAMS } = await import("../src/door/verdict.ts");
		const env = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
		const why = (command: string, doors?: ReadonlySet<string>) => {
			const prep = prepare({ tool: "bash", input: { command } }, { env, cwd: env.root });
			return outsideReason({ decision: "allow", stage: "rule", subjects: [], envelope: false } as never, prep, env, env.root, doors);
		};
		for (const c of ["ps aux | grep tart", "pgrep -f tart"]) {
			expect([c, why(c)]).toEqual([c, "host-only"]);
			expect([c, why(c, HELPER_PROGRAMS)]).toEqual([c, undefined]);
		}
		expect(why("herdr pane list", HELPER_PROGRAMS)).toBe("host-only");
		expect(why("ps aux; herdr pane list", HELPER_PROGRAMS)).toBe("host-only");
		expect(why("ps aux && curl https://example.com", HELPER_PROGRAMS)).toBe("net");
	});
	test("P2.3 (D5, Open question 19): herdr by its bare name is served by its plain door in every herdrKind; without doors the f432068 reasons", async () => {
		const { outsideReason } = await import("../src/box/boxable.ts");
		const { prepare } = await import("../src/decide.ts");
		const env = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
		const DOORS = new Set(["ps", "pgrep", "ssh", "git", "herdr"]);
		const why = (command: string, doors?: ReadonlySet<string>) => {
			const prep = prepare({ tool: "bash", input: { command } }, { env, cwd: env.root });
			return outsideReason({ decision: "allow", stage: "rule", subjects: [], envelope: false } as never, prep, env, env.root, doors);
		};
		// read, screen (net tag) and act (remote-exec tag): all through the door.
		for (const c of ["herdr pane list", "herdr pane layout --pane w1:p2", "herdr pane read p1 --lines 50", "herdr pane run p1 ls", "herdr --machine oma pane list", "ps aux; herdr pane list"]) expect([c, why(c, DOORS)]).toEqual([c, undefined]);
		// Without doors: as at f432068.
		expect(why("herdr pane list")).toBe("host-only");
		expect(why("herdr pane read p1")).toBe("net");
		expect(why("herdr pane run p1 ls")).toBe("remote");
		// By path it skips the shim and keeps its route; beside a network call it keeps the legacy route (T25).
		expect(why("/opt/homebrew/bin/herdr pane list", DOORS)).toBe("host-only");
		expect(why("herdr pane list && curl https://example.com", DOORS)).toBe("net");
	});
});

describe("T23 P2.2 (D5, V34): outsideReason with the built-in doors", () => {
	const DOORS = new Set(["ps", "pgrep", "ssh", "scp", "rsync", "git"]);
	const d = { decision: "ask", stage: "fallback", subjects: [], envelope: false } as unknown as Decision;
	const why = (cmd: string, doors?: ReadonlySet<string>) => {
		const prep = prepare({ tool: "bash", input: { command: cmd } }, { env, cwd: root });
		return outsideReason({ ...d, subjects: prep.subjects }, prep, env, root, doors);
	};
	test("served by a door: ssh, git fetch / push / ls-remote route box", () => {
		for (const cmd of ["ssh omarchy-ts uname -a", "ssh h 'ls -la'", "git fetch origin", "git push origin main", "git ls-remote origin", "ps aux | grep x"]) expect([cmd, why(cmd, DOORS)]).toEqual([cmd, undefined]);
	});
	test("owner decision 2026-12-20: scp and rsync to another machine are never door-served (aeb7e07's host card), even named in the door set", () => {
		for (const cmd of ["scp /a/b h:/tmp/", "rsync -a /a/ h:/b/", "scp h:/x /a/y"]) expect([cmd, why(cmd, new Set([...DOORS, "scp", "rsync"]))]).toEqual([cmd, "remote"]);
		expect(why("rsync -a /a/ /b/", DOORS)).toBeUndefined();
	});
	test("not served: git pull, clone, submodule (Open question 21), an absolute-path ssh, a network command beside a door program", () => {
		expect(why("git pull", DOORS)).toBe("net");
		expect(why("git clone https://x/y", DOORS)).toBe("net");
		expect(why("git submodule update", DOORS)).toBe("net");
		expect(why("/usr/bin/ssh h ls", DOORS)).toBe("remote");
		expect(why("git fetch && curl https://example.com", DOORS)).toBe("net");
		expect(why("ssh h ls && docker exec c ls", DOORS)).toBe("remote");
	});
	test("no doors (Linux, doors off, paused, box off): the f432068 reasons", () => {
		expect(why("ssh omarchy-ts uname -a")).toBe("remote");
		expect(why("git push origin main")).toBe("net");
		expect(why("scp /a/b h:/tmp/")).toBe("remote");
	});
});

describe("T24 (D5, review G1 F2): a job never takes the host route", () => {
	const base: RouteInput = { decision: "allow", stage: "rule", forcedAsk: false, hasUI: true, approved: false, outside: undefined, walled: false, backend: "seatbelt", paused: false, configured: true, enabled: true, job: true };
	const at = (o: Partial<RouteInput>) => bashRoute({ ...base, ...o });
	test("every outside value, walled, bwrap, paused, not configured, box off, no UI: block, approved or not, whatever the verdict", () => {
		for (const approved of [false, true])
			for (const v of [{ decision: "allow", stage: "rule" }, { decision: "ask", stage: "fallback", forcedAsk: true }, { decision: "deny", stage: "monitor" }] as Partial<RouteInput>[])
				for (const o of [...(["net", "remote", "host-only", "publish", "outside-root"] as Outside[]).map((outside) => ({ outside })), { walled: true }, { backend: "bwrap" }, { backend: undefined }, { paused: true }, { configured: false }, { enabled: false }, { hasUI: false }] as Partial<RouteInput>[])
					expect([o, v, approved, at({ ...v, ...o, approved })]).toEqual([o, v, approved, "block"]);
	});
	test("a boxable allow is boxed; a card owed is a card and its yes is boxed; a monitor card's yes is boxed; other denials block", () => {
		expect(at({})).toBe("box");
		expect(at({ decision: "ask", stage: "fallback", forcedAsk: true })).toBe("card");
		expect(at({ decision: "ask", stage: "fallback", forcedAsk: true, approved: true })).toBe("box");
		expect(at({ decision: "deny", stage: "monitor" })).toBe("card");
		expect(at({ decision: "deny", stage: "monitor", approved: true })).toBe("box");
		expect(at({ decision: "deny", stage: "hard-deny" })).toBe("block");
	});
	test("job false: the T22 route unchanged", () => {
		expect(at({ job: false, outside: "net" })).toBe("legacy");
		expect(at({ job: false, backend: "bwrap" })).toBe("legacy");
	});
});
