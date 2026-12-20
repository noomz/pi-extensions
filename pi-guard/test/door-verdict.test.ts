/** T23 P2.1 Task 3: the pure door verdict (SPEC-boundary I.door, V19, V23, V17, Open question 8). */
import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { crossingKey, KEEP } from "../src/boundary.ts";
import { boxCanWrite, type DoorCall, type DoorCtx, doorFacts, doorVerdict, helperName } from "../src/door/verdict.ts";
import { REFUSED_DOOR, refusedDoorProgram } from "../src/door/programs.ts";
import { HELPER_ARGV } from "../src/door/ps.ts";
import type { Env } from "../src/effects.ts";
import { parseRule, type Rule } from "../src/rules.ts";

const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "door-verdict-")));
afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
const home = path.join(top, "home");
const root = path.join(home, "proj");
fs.mkdirSync(path.join(root, "sub"), { recursive: true });
fs.writeFileSync(path.join(root, "notes.txt"), "x");
const env: Env = { root, home, cdpath: false, scratch: ["/private/tmp"] };
// A host PATH stand-in: real programs by name; a link to a shell; one program inside the session folder.
const binDir = path.join(top, "bin");
fs.mkdirSync(binDir);
fs.symlinkSync("/bin/sh", path.join(binDir, "innocent"));
fs.writeFileSync(path.join(root, "tool"), "#!/bin/sh\n", { mode: 0o755 });
const HOST: Record<string, string> = { ps: "/bin/ps", pgrep: "/usr/bin/pgrep", rm: "/bin/rm", herdr: "/opt/homebrew/bin/herdr", innocent: "/bin/sh", mytool: path.join(root, "tool"), launchctl: "/bin/launchctl", git: "/usr/bin/git" };

const RUN = "toolu_1-abcd0123";
const ctxOf = (o: Partial<DoorCtx> = {}): DoorCtx => ({
	env,
	boundary: { folders: [{ path: root, undo: true, from: "start" }] },
	rules: [],
	marked: false,
	answers: new Map(),
	refused: new Set(),
	inflight: new Set([RUN]),
	resolve: (p) => (path.isAbsolute(p) ? (fs.existsSync(p) ? fs.realpathSync(p) : undefined) : HOST[p]),
	exists: (p) => fs.existsSync(p),
	...o,
});
const call = (argv: string[], o: Partial<DoorCall> = {}): DoorCall => ({ run: RUN, pid: 123, cwd: root, argv, ...o });
const rule = (text: string): Rule => {
	const r = parseRule(text, env, { pathGlob: `${root}/**` }).rule;
	if (!r) throw new Error(`bad rule ${text}`);
	return r;
};
const why = (argv: string[], o: Partial<DoorCtx> = {}, c: Partial<DoorCall> = {}) => {
	const v = doorVerdict(call(argv, c), ctxOf(o));
	return v.kind === "refuse" ? v.why : v.kind;
};

describe("doorVerdict refuses (I.door)", () => {
	test("review 2, finding 3: hard-deny, saved deny rules and refused names read the call in any case and as resolved", () => {
		const fold = { resolve: (p: string) => ({ PS: "/bin/ps", ps: "/bin/ps", PGREP: "/usr/bin/pgrep", RM: "/bin/rm", BASH: "/bin/bash", "/bin/PS": "/bin/ps" })[p] };
		expect(why(["PS", "aux"], { ...fold, rules: [rule("deny ps *")] })).toContain("denied by saved rule");
		expect(why(["/bin/PS", "aux"], { ...fold, rules: [rule("deny ps *")] })).toContain("denied by saved rule");
		expect(why(["PGREP", "tart"], { ...fold, rules: [rule("deny pgrep *")] })).toContain("denied by saved rule");
		expect(doorFacts(call(["RM", "-rf", "/"]), ctxOf(fold)).facts.hardDenied).toBe(true);
		expect(why(["BASH", "-c", "x"], fold)).toContain("cannot run at a door");
		expect(refusedDoorProgram("Python")).toBe(true);
		expect(refusedDoorProgram("PYTHON3.12")).toBe(true);
		expect(why(["PS", "aux"], fold)).toBe("card");
		expect(helperName({ argv: ["PGREP", "tart"] }, fold)).toBe("pgrep");
		expect(helperName({ argv: ["/bin/PS"] }, fold)).toBe("ps");
	});
	test("review 2, finding 5: .. inside values, @/abs, every =, FILE://, ~user and a NUL byte are refused", () => {
		const cases = [
			"--file=a/../../../../.zshrc",
			"-fa/../../../../.zshrc",
			`@${home}/.ssh/id_ed25519`,
			`--data=@${root}/.env`,
			`--opt=k=v=${home}/.ssh/id_ed25519`,
			`FILE://${home}/.ssh/id_ed25519`,
			"--file=~user/.ssh/id_ed25519",
			`${home}/.zshrc\0.txt`,
			`${root}/.env\0.txt`,
		];
		for (const a of cases) expect([a, why(["ps", a])]).not.toEqual([a, "card"]);
		// Real ps and pgrep arguments still get the card.
		for (const args of [["-o", "pid=,comm="], ["-fl", "tart"], ["-p", "1"], ["aux"], ["-o", "user:20,pid"], ["-ef"], ["-x", "a.b"]]) expect([args, why(["ps", ...args])]).toEqual([args, "card"]);
	});
	test("review 2, finding 2: an absolute path with .., a case-changed guard path and a link to one are refused", () => {
		fs.mkdirSync(path.join(root, ".pi"), { recursive: true });
		fs.writeFileSync(path.join(root, ".pi", "pi-guard.json"), "{}");
		fs.symlinkSync(path.join(root, ".pi", "pi-guard.json"), path.join(root, "g"));
		fs.symlinkSync(home, path.join(root, "up"));
		expect(why(["ps", `${root}/sub/../.zshrc`])).toContain("no .. in a path");
		expect(why(["ps", `${root}/up/../.zshrc`])).toContain("no .. in a path");
		expect(why(["ps", path.join(root, "g")])).toContain("pi-guard's own");
		expect(why(["ps", `--config=${path.join(root, "g")}`])).toContain("pi-guard's own");
		if (process.platform === "darwin") expect(why(["ps", path.join(root, ".PI", "pi-guard.json")])).toContain("pi-guard's own");
	});
	test("review 2, finding 9: the run's own once grants, a linked home's caches and a case-changed cache count as box-writable", () => {
		const once = path.join(top, "once-folder");
		expect(boxCanWrite(path.join(once, "tool"), { ...ctxOf(), writable: [once] })).toBe(true);
		expect(why(["x"], { resolve: () => path.join(once, "tool"), writable: [once] })).toContain("folder the sandbox can write");
		const linkHome = path.join(top, "home-link");
		fs.symlinkSync(home, linkHome);
		expect(boxCanWrite(path.join(home, ".cache", "x"), { ...ctxOf(), env: { ...env, home: linkHome } })).toBe(true);
		if (process.platform === "darwin") expect(boxCanWrite(path.join(home, ".CACHE", "x"), ctxOf())).toBe(true);
		expect(boxCanWrite("/bin/ps", ctxOf())).toBe(false);
	});
	test("review 2, finding 11b: a call whose cwd is not an absolute path (unread) is refused", () => {
		expect(why(["ps", "aux"], {}, { cwd: "" })).toContain("could not read the caller's folder");
		expect(why(["ps"], {}, { cwd: "proj" })).toContain("could not read the caller's folder");
		expect(why(["ps", "aux"])).toBe("card");
	});
	test("an unknown run, and one not in flight", () => {
		expect(why(["ps"], {}, { run: "other-run" })).toContain("only for calls of this session");
		expect(why(["ps"], { inflight: new Set() })).toContain("only for calls of this session");
	});
	test("a program not found on the host PATH", () => {
		expect(why(["nosuchprog"])).toContain("not found");
	});
	test("a program inside a session folder, scratch or a cache (the box could write it)", () => {
		expect(why(["mytool"])).toContain("folder the sandbox can write");
		const inScratch = "/private/tmp";
		expect(why(["x"], { resolve: () => path.join(inScratch, "x") })).toContain("folder the sandbox can write");
		expect(why(["x"], { resolve: () => path.join(home, ".cache", "x") })).toContain("folder the sandbox can write");
	});
	test("every name in REFUSED_DOOR, by name, by absolute path and by a link to one", () => {
		for (const name of REFUSED_DOOR) {
			const v = doorVerdict(call([name, "-c", "x"]), ctxOf({ resolve: () => `/usr/bin/${name}` }));
			expect([name, v.kind]).toEqual([name, "refuse"]);
			const abs = doorVerdict(call([`/usr/bin/${name}`]), ctxOf({ resolve: () => `/usr/bin/${name}` }));
			expect([name, abs.kind]).toEqual([name, "refuse"]);
		}
		expect(why(["python3.12", "-c", "x"], { resolve: () => "/usr/bin/python3.12" })).toContain("cannot run at a door");
		expect(why(["innocent"])).toContain("/bin/sh");
		expect(why([path.join(binDir, "innocent")])).toContain("/bin/sh");
	});
	test("review F7: macOS exec wrappers, awk, sqlite3, expect, tcl, lua, editors, pagers, kill, EXEC_DENIED and PROJECT_CODE are refused by name, absolute path and link", () => {
		const added = ["arch", "caffeinate", "xcrun", "taskpolicy", "security", "su", "login", "awk", "gawk", "nawk", "expect", "tclsh", "wish", "sqlite3", "lua", "vi", "vim", "nvim", "emacs", "nano", "less", "more", "man", "kill", "pkill", "killall", "pnpx", "twine", "vsce"];
		const execDenied = ["open", "osascript", "launchctl", "security"];
		const projectCode = ["npm", "bun", "node", "deno", "pip3", "bundle", "gem", "composer", "dotnet", "mise", "docker", "podman", "terraform", "brew"];
		const links = fs.mkdtempSync(path.join(top, "links-"));
		for (const name of new Set([...added, ...execDenied, ...projectCode])) {
			expect([name, REFUSED_DOOR.has(name)]).toEqual([name, true]);
			expect([name, why([name], { resolve: () => `/usr/bin/${name}` })]).toEqual([name, expect.stringContaining("cannot run at a door")]);
			expect([name, doorVerdict(call([`/usr/bin/${name}`]), ctxOf({ resolve: () => `/usr/bin/${name}` })).kind]).toEqual([name, "refuse"]);
			// A link with an innocent name whose real path is the refused program.
			const target = path.join(links, name);
			fs.writeFileSync(target, "#!/bin/sh\n", { mode: 0o755 });
			const link = path.join(links, `safe-${name}`);
			fs.symlinkSync(target, link);
			expect([name, why([link])]).toEqual([name, expect.stringContaining("cannot run at a door")]);
		}
	});
	test("the built-in door programs are not refused by name (their own door would refuse them)", () => {
		for (const name of ["git", "ssh", "scp", "rsync"]) expect([name, REFUSED_DOOR.has(name), refusedDoorProgram(name)]).toEqual([name, false, false]);
	});
	test("a relative path argument", () => {
		for (const a of [".", "..", "./x", "../x", "~x", "~/x", "notes.txt", "sub"]) expect([a, why(["ps", a])]).toEqual([a, expect.stringContaining("absolute paths only")]);
		expect(why(["ps", "notes.txt"], {}, { cwd: "/" })).toBe("card");
	});
	test("an argument at or under a guard path or a never-list entry", () => {
		expect(why(["ps", path.join(home, ".pi/agent/pi-guard/rules.json")])).toContain("pi-guard's own");
		expect(why(["ps", path.join(home, ".ssh/id_ed25519")])).toContain("never read");
		expect(why(["ps", path.join(home, ".zshrc")])).toContain("never written");
		expect(why(["ps", `--file=${path.join(home, ".ssh")}`])).toContain("never read");
	});
	test("review F6: flag values, short-flag tails, file:// URLs and ~/ values are read; a secret name is refused", () => {
		const ssh = path.join(home, ".ssh/id_ed25519");
		expect(why(["ps", `-f${ssh}`])).toContain("never read");
		expect(why(["ps", "-xf~/.ssh/id_ed25519"])).toContain("never read");
		expect(why(["ps", "--file=~/.zshrc"])).toContain("never written");
		expect(why(["ps", `file://${ssh}`])).toContain("never read");
		expect(why(["ps", `--in=file://${home}/.zshrc`])).toContain("never written");
		expect(why(["ps", `-Ffile://${home}/.pi/agent/pi-guard/rules.json`])).toContain("pi-guard's own");
		expect(why(["ps", path.join(root, ".env")])).toContain("secret");
		expect(why(["ps", `--env-file=${path.join(root, ".env")}`])).toContain("secret");
		expect(why(["ps", `-e${path.join(root, "prod.pem")}`])).toContain("secret");
		// A relative value would name a path from the door's fixed folder (~/.local/state/pi-guard/cwd).
		for (const a of ["--key=../../../../.ssh/id_ed25519", "-f../../../../.zshrc", "--x=.", "--x=..", "-f./x", "-f..", "if=../x"]) expect([a, why(["ps", a])]).toEqual([a, expect.stringContaining("absolute paths only")]);
		// Not paths: the helper's own forms stay a card.
		for (const args of [["-fl", "tart"], ["-o", "pid=,comm="], ["-p", "1"], ["aux"], ["-ef"], ["-u", "me", "-x", "tart"]]) expect([args, why(["pgrep", ...args])]).toEqual([args, "card"]);
	});
	test("a service start (V23)", () => {
		expect(why(["git", "maintenance", "start"])).toContain("starting a service");
	});
	test("hard-deny and a saved deny rule, with the rule named (V17)", () => {
		expect(why(["rm", "-rf", "/"])).toContain("refused at the door (");
		expect(why(["ps", "aux"], { rules: [rule("deny ps *")] })).toContain("denied by saved rule");
	});
	test("P2.3: a built-in door program (by name or real path) has no plain door", () => {
		expect(why(["git", "fetch"])).toContain("which has no plain door");
		expect(why(["mygit", "fetch"], { resolve: (p: string) => ({ mygit: "/usr/bin/git" })[p] })).toContain("is git, which has no plain door");
		expect(why(["myssh", "h"], { resolve: (p: string) => ({ myssh: "/usr/bin/ssh" })[p] })).toContain("is ssh, which has no plain door");
		expect(why(["herdr", "pane", "list"])).toBe("card");
	});
	test("a refused helper is not asked again (V33)", () => {
		expect(why(["pgrep", "tart"], { refused: new Set([crossingKey({ kind: "helper" })]) })).toContain("not asked again");
	});
});

describe("doorVerdict asks and runs (V19, Open question 8)", () => {
	test("a helper call with no answer is a card naming the fixed program and the call's argv", () => {
		const v = doorVerdict(call(["ps", "aux"]), ctxOf());
		expect(v).toEqual({ kind: "card", door: "helper", key: "helper", program: HELPER_ARGV[0], argv: ["ps", "aux"] });
	});
	test("a saved allow rule does not turn the card into a run", () => {
		expect(doorVerdict(call(["ps", "aux"]), ctxOf({ rules: [rule("ps *"), rule("ps aux")] })).kind).toBe("card");
	});
	test("a session answer runs, and the run carries it", () => {
		const v = doorVerdict(call(["pgrep", "-f", "tart"]), ctxOf({ answers: new Map([["helper", "session"]]) }));
		expect(v.kind === "run" && v.answer).toBe("session");
	});
	test("a session marked by a secret read asks even with a session answer", () => {
		expect(doorVerdict(call(["ps"]), ctxOf({ marked: true, answers: new Map([["helper", "session"]]) })).kind).toBe("card");
	});
	test("every verdict that is not a refusal is a card or a run with an answer", () => {
		for (const o of [{}, { answers: new Map([["helper", "session" as const]]) }, { marked: true }]) {
			const v = doorVerdict(call(["ps"]), ctxOf(o));
			if (v.kind === "run") expect(["once", "session", "machine", "local"]).toContain(v.answer);
			else expect(v.kind).toBe("card");
		}
	});
	test("the helper asks once (I.keep) and the builtin kind asks once per session", () => {
		expect(KEEP.helper.card).toBe("once");
		expect(KEEP.builtin.card).toBe("session");
		expect(crossingKey({ kind: "builtin", program: "/usr/bin/ssh", args: ["h", "ls"] })).toBe('builtin:["/usr/bin/ssh","h","ls"]');
	});
});
