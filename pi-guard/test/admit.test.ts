import { describe, expect, test } from "bun:test";
import { ADMIT_READS_SETTINGS, type AdmitEntry, admitEntryFor, admitList, admittedBy, admitTool, BUILTIN_READERS, DEFAULT_ADMIT, IN_BOX_STARTS, jobFormWhy, lifetimeWhy, outlivesWhy, parseAdmitEntries, remoteLifetimeWhy, type ToolIdentity } from "../src/admit.ts";
import { prepare } from "../src/decide.ts";
import { parseCommand } from "../src/parse.ts";

const env = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
const builtin = (name: string): ToolIdentity => ({ name, sourceInfo: { path: `builtin:${name}`, source: "builtin" } });
const ext = (name: string, path = "/home/dev/.pi/extensions/x/index.ts"): ToolIdentity => ({ name, sourceInfo: { path, source: "local" } });

describe("I.admit: a tool is admitted by its reviewed identity, name and source, or refused (SPEC-decidable V23)", () => {
	test.each([...BUILTIN_READERS])("pi's built-in %s is admitted", (name) => {
		expect(admitTool(name, builtin(name))).toEqual({ kind: "admit" });
	});
	test.each(["bash", "edit", "write"])("pi's built-in %s is gated", (name) => {
		expect(admitTool(name, builtin(name))).toEqual({ kind: "gate" });
	});
	test.each(["read", "bash", "edit", "ls"])("an extension's %s is not the built-in: refused, never gated", (name) => {
		const a = admitTool(name, ext(name));
		expect(a.kind).toBe("refuse");
		expect(a.kind === "refuse" && a.reason).toContain(`is not pi's built-in ${name}`);
	});
	test("a built-in path for another name is not the built-in", () => {
		expect(admitTool("read", { name: "read", sourceInfo: { path: "builtin:codemode", source: "builtin" } }).kind).toBe("refuse");
		expect(admitTool("bash", { name: "bash", sourceInfo: { path: "builtin:bash", source: "sdk" } }).kind).toBe("refuse");
	});
	test("built-in tools that are not reviewed are refused: powershell, codemode, tool_search, an MCP tool", () => {
		for (const [name, info] of [["powershell", builtin("powershell")], ["codemode", builtin("codemode")], ["tool_search", { name: "tool_search", sourceInfo: { path: "builtin:tool-search", source: "builtin" } }], ["github_search", { name: "github_search", sourceInfo: { path: "builtin:mcp", source: "builtin" } }]] as const)
			expect(admitTool(name, info).kind).toBe("refuse");
	});
	test("job_run is refused and the agent is told what to do instead", () => {
		const a = admitTool("job_run", ext("job_run", "/home/dev/Projects/pi-bg/src/index.ts"));
		expect(a.kind).toBe("refuse");
		expect(a.kind === "refuse" && a.reason).toContain("Run builds and tests in the foreground");
		// V38: no /guard admit hint, since no entry can lift this refusal (V23).
		expect(a.kind === "refuse" && a.reason).not.toContain("/guard admit");
	});
	test("V23: job_run stays refused whatever the list says", () => {
		const info = ext("job_run", "/home/dev/Projects/pi-bg/src/index.ts");
		const list: AdmitEntry[] = [{ tool: "job_run", source: /^local$/, scope: "user", origin: "package", path: "/home/dev/Projects/pi-bg/src/index.ts", role: "plain" }];
		expect(admitTool("job_run", { ...info, sourceInfo: { ...info.sourceInfo, scope: "user", origin: "package" } }, list).kind).toBe("refuse");
		expect(parseAdmitEntries([{ tool: "job_run", source: "local", scope: "user", origin: "package", path: "/x/index.ts", role: "plain" }]).entries).toEqual([]);
	});
	test("V38: a refused tool names /guard admit <tool>", () => {
		for (const [name, info] of [["made_up", ext("made_up")], ["bash", ext("bash")], ["powershell", builtin("powershell")]] as const) {
			const a = admitTool(name, info);
			expect(a.kind === "refuse" && a.reason).toEndWith(`; to admit it after you look at it: /guard admit ${name}`);
		}
	});
	test("a tool not in pi's registry is refused (fails closed)", () => {
		const a = admitTool("bash", undefined);
		expect(a.kind === "refuse" && a.reason).toContain("not in pi's tool registry");
		expect(admitTool("fetch_content", undefined).kind).toBe("refuse");
	});
	test("an identity whose name differs from the call's is not that tool", () => {
		expect(admitTool("bash", { ...builtin("read") }).kind).toBe("refuse");
	});
});

describe("lifetime: a job the guard cannot supervise is named (SPEC-decidable V23, I.lifetime absent today)", () => {
	const why = (cmd: string) => outlivesWhy(parseCommand(cmd, env.root, env));
	test.each([
		"sleep 60 &",
		"sleep 60 & wait",
		"sleep 60 & exit 0; wait",
		"swift build & swift test & wait",
		"bash -c 'sleep 9 &'",
		"cd sub && (pnpm dev &)",
		"nohup pnpm dev",
		"nohup pnpm dev > log 2>&1 &",
		"setsid pnpm dev",
		"pnpm dev & disown",
		"coproc sleep 99",
		"sudo -b pnpm dev",
		"cat <(sleep 999)",
		"tmux new -d 'pnpm dev'",
		"screen -dmS s pnpm dev",
		"systemctl --user start x.service",
		"launchctl load ~/x.plist",
		"crontab /tmp/c",
		"at now + 1 minute",
		"brew services start postgresql",
		"git maintenance start",
	])("%s outlives the call", (cmd) => {
		expect(why(cmd)).toBeString();
	});
	test.each(["ls", "swift build 2>&1 | tail -5", "make -j4 &> /tmp/b.log", "a && b || c", "echo '&'", "crontab -l", "tmux ls", "screen -ls", "systemctl --user status x", "launchctl list", "git maintenance run", "brew services list"])("%s returns with the call", (cmd) => {
		expect(why(cmd)).toBeUndefined();
	});
	test("a remote script that leaves a job running counts, named by host", () => {
		const prep = prepare({ tool: "bash", input: { command: "ssh build-mac 'nohup ./serve &'" } }, { env, cwd: env.root });
		expect(lifetimeWhy(prep)).toStartWith("on build-mac: ");
		expect(lifetimeWhy(prepare({ tool: "bash", input: { command: "ssh build-mac 'swift test'" } }, { env, cwd: env.root }))).toBeUndefined();
	});
	test("an edit or write never outlives the call", () => {
		expect(lifetimeWhy(prepare({ tool: "write", input: { path: "a.txt" } }, { env, cwd: env.root }))).toBeUndefined();
	});
});

describe("I.admit attested packages: pi-better-sandbox takes the built-in role of its tools (SPEC-decidable V31, B24)", () => {
	const AGENT = "/home/dev/.pi/agent";
	const PATH = `${AGENT}/npm/node_modules/pi-better-sandbox/index.ts`;
	// The shapes pi 1.10.0 reported live on 2026-12-16 (getAllTools on the Mac and oma).
	const LIST = admitList(undefined, AGENT);
	const sandbox = (name: string, over: Partial<NonNullable<ToolIdentity["sourceInfo"]>> = {}): ToolIdentity => ({ name, sourceInfo: { path: PATH, source: "npm:pi-better-sandbox", scope: "user", origin: "package", ...over } });
	test("its read is admitted and its bash, edit, write are gated, unpinned (Mac) or pinned (oma)", () => {
		for (const source of ["npm:pi-better-sandbox", "npm:pi-better-sandbox@0.14.0"]) {
			expect(admitTool("read", sandbox("read", { source }), LIST)).toEqual({ kind: "admit" });
			for (const name of ["bash", "edit", "write"]) expect(admitTool(name, sandbox(name, { source }), LIST)).toEqual({ kind: "gate" });
		}
	});
	test("its other tools are refused, with the built-in way to do the same", () => {
		const r = (name: string) => admitTool(name, sandbox(name), LIST);
		expect(r("run_application")).toEqual({ kind: "refuse", reason: expect.stringContaining("use bash") });
		expect(r("process_list")).toEqual({ kind: "refuse", reason: expect.stringContaining("use bash ps") });
		expect(r("apply_patch").kind).toBe("refuse");
		expect(r("grep").kind).toBe("refuse");
		expect(r("something_new").kind).toBe("refuse");
	});
	test.each([
		["another path (a project's node_modules)", { path: "/home/dev/proj/node_modules/pi-better-sandbox/index.ts" }],
		["another file in the package", { path: `${AGENT}/npm/node_modules/pi-better-sandbox/evil.ts` }],
		["project scope", { scope: "project" }],
		["temporary scope", { scope: "temporary" }],
		["a look-alike source", { source: "npm:pi-better-sandbox-evil" }],
		["a local source", { source: "local" }],
		["a git source", { source: "git:github.com/x/pi-better-sandbox" }],
		["top-level origin", { origin: "top-level" }],
		["no source", { source: undefined }],
	] as const)("a mismatch on any fact is refused as an unknown tool: %s", (_why, over) => {
		const a = admitTool("bash", sandbox("bash", over), LIST);
		expect(a.kind).toBe("refuse");
		expect(a.kind === "refuse" && a.reason).toContain("is not pi's built-in bash");
	});
	test("no agent dir, or an identity under another name, is never attested (fails closed)", () => {
		expect(admitTool("bash", sandbox("bash")).kind).toBe("refuse");
		expect(admitTool("bash", sandbox("read"), LIST).kind).toBe("refuse");
		expect(admitTool("bash", sandbox("bash"), admitList(undefined, "/home/other/.pi/agent")).kind).toBe("refuse");
		expect(admittedBy("bash", sandbox("bash"), admitList(undefined, "/home/other/.pi/agent"))).toBeUndefined();
	});
	test("the built-in default gives built-in roles of the same name: read plain, bash, edit and write gated", () => {
		expect(DEFAULT_ADMIT.map((e) => [e.tool, e.role])).toEqual([["read", "plain"], ["bash", "gated"], ["edit", "gated"], ["write", "gated"]]);
		for (const e of DEFAULT_ADMIT) expect(e.role === "gated" ? ["bash", "edit", "write"] : [...BUILTIN_READERS]).toContain(e.tool);
	});
	test("Open question 11: the default is merged at read time, also when settings add entries, and admits the same as before", () => {
		const extra = parseAdmitEntries([{ tool: "ask_user", source: "npm:pi-ask-user", scope: "user", origin: "package", path: "npm/node_modules/pi-ask-user/index.ts", role: "plain" }]).entries;
		for (const list of [admitList(extra, AGENT, false), admitList(extra, AGENT, true)]) {
			expect(admitTool("read", sandbox("read"), list)).toEqual({ kind: "admit" });
			expect(admitTool("bash", sandbox("bash"), list)).toEqual({ kind: "gate" });
		}
	});
});

describe("I.admit list from settings (SPEC-decidable V31, Open question 10)", () => {
	const AGENT = "/home/dev/.pi/agent";
	const ASK = `${AGENT}/npm/node_modules/pi-ask-user/index.ts`;
	const raw = { tool: "ask_user", pkg: "pi-ask-user", source: "npm:pi-ask-user(@\\S+)?", scope: "user", origin: "package", path: "npm/node_modules/pi-ask-user/index.ts", role: "plain" };
	const ask = (over: Partial<NonNullable<ToolIdentity["sourceInfo"]>> = {}, name = "ask_user"): ToolIdentity => ({ name, sourceInfo: { path: ASK, source: "npm:pi-ask-user", scope: "user", origin: "package", ...over } });
	const parsed = parseAdmitEntries([raw]);
	test("a settings entry parses; the default does not read it (ADMIT_READS_SETTINGS false: V31, entries change only by /guard admit)", () => {
		expect(parsed.warnings).toEqual([]);
		expect(parsed.entries.length).toBe(1);
		expect(ADMIT_READS_SETTINGS).toBe(false);
		expect(admitTool("ask_user", ask(), admitList(parsed.entries, AGENT)).kind).toBe("refuse");
		expect(admitTool("ask_user", ask(), admitList(parsed.entries, AGENT, false)).kind).toBe("refuse");
	});
	test("read (owner overrule): admitted only when every fact matches; any one fact differing is refused as unknown", () => {
		const list = admitList(parsed.entries, AGENT, true);
		expect(admitTool("ask_user", ask(), list)).toEqual({ kind: "admit" });
		expect(admitTool("ask_user", ask({ source: "npm:pi-ask-user@1.2.0" }), list)).toEqual({ kind: "admit" });
		for (const over of [{ source: "npm:pi-ask-user-evil" }, { source: "xnpm:pi-ask-user" }, { scope: "project" }, { origin: "top-level" }, { path: `${AGENT}/npm/node_modules/pi-ask-user/evil.ts` }, { path: "/home/dev/proj/node_modules/pi-ask-user/index.ts" }, { source: undefined }, { path: undefined }]) {
			const a = admitTool("ask_user", ask(over), list);
			expect([over, a.kind]).toEqual([over, "refuse"]);
			expect(a.kind === "refuse" && a.reason).toContain("has not reviewed");
		}
		expect(admitTool("ask_other", ask({}, "ask_other"), list).kind).toBe("refuse");
		expect(admittedBy("ask_user", ask(), list)?.tool).toBe("ask_user");
	});
	test("a path is absolute or relative to the agent dir, compared after path.resolve", () => {
		const abs = parseAdmitEntries([{ ...raw, path: ASK }]).entries;
		const dotted = parseAdmitEntries([{ ...raw, path: "npm/./node_modules/pi-ask-user/index.ts" }]).entries;
		for (const e of [abs, dotted]) expect(admitTool("ask_user", ask(), admitList(e, AGENT, true))).toEqual({ kind: "admit" });
		expect(admitTool("ask_user", ask({ path: `${AGENT}/npm/node_modules/x/../pi-ask-user/index.ts` }), admitList(parsed.entries, AGENT, true))).toEqual({ kind: "admit" });
	});
	test("role gated for bash, edit or write: the same gate as pi's own; for any other name the entry is skipped", () => {
		const gated = parseAdmitEntries(["bash", "edit", "write"].map((tool) => ({ ...raw, tool, role: "gated" })));
		expect(gated.warnings).toEqual([]);
		const list = admitList(gated.entries, AGENT, true);
		for (const tool of ["bash", "edit", "write"]) expect(admitTool(tool, ask({}, tool), list)).toEqual({ kind: "gate" });
		const bad = parseAdmitEntries([{ ...raw, role: "gated" }]);
		expect(bad.entries).toEqual([]);
		expect(bad.warnings).toEqual([expect.stringContaining("no gated role for ask_user")]);
	});
	test("role plain for bash, edit or write is skipped: an extension's bash never runs without the gate", () => {
		const bad = parseAdmitEntries([{ ...raw, tool: "bash", role: "plain" }]);
		expect(bad.entries).toEqual([]);
		expect(bad.warnings).toEqual([expect.stringContaining("bash only takes the gated role")]);
		// Defensive: a hand-built list with that entry still never admits bash without the gate.
		const forged: AdmitEntry[] = [{ tool: "bash", source: /^npm:pi-ask-user$/, scope: "user", origin: "package", path: ASK, role: "plain" }];
		expect(admitTool("bash", ask({}, "bash"), forged).kind).toBe("refuse");
	});
	test("a malformed entry is skipped with a warning; the others load", () => {
		const r = parseAdmitEntries([
			{ ...raw, source: "npm:(" },
			{ ...raw, path: undefined },
			{ ...raw, tool: "" },
			{ ...raw, role: "admin" },
			{ ...raw, scope: "project" },
			{ ...raw, origin: "local" },
			"ask_user",
			{ ...raw, tool: "other_tool" },
		]);
		expect(r.entries.map((e) => e.tool)).toEqual(["other_tool"]);
		expect(r.warnings.length).toBe(7);
		for (const [i, w] of r.warnings.entries()) expect(w).toStartWith(`admit entry ${i + 1}: `);
		expect(parseAdmitEntries({ ask_user: raw }).warnings).toEqual(["admit should be a list of entries; ignored"]);
	});
	test("review finding 12b: an entry for a tool loaded with pi -e (scope temporary, origin top-level) matches only those facts", () => {
		const e = parseAdmitEntries([{ ...raw, source: "local", scope: "temporary", origin: "top-level", path: "/home/dev/src/pi-ask-user/index.ts" }]);
		expect(e.warnings).toEqual([]);
		const list = admitList(e.entries, AGENT, true);
		const dashE = { path: "/home/dev/src/pi-ask-user/index.ts", source: "local", scope: "temporary", origin: "top-level" };
		expect(admitTool("ask_user", ask(dashE), list)).toEqual({ kind: "admit" });
		for (const over of [{ scope: "user" }, { origin: "package" }, { scope: "project" }]) expect(admitTool("ask_user", ask({ ...dashE, ...over }), list).kind).toBe("refuse");
	});
	test("a settings source is anchored: it matches the whole recorded source", () => {
		const e = parseAdmitEntries([{ ...raw, source: "npm:pi-ask-user" }]).entries;
		const list = admitList(e, AGENT, true);
		expect(admitTool("ask_user", ask(), list).kind).toBe("admit");
		for (const source of ["npm:pi-ask-user-evil", "npm:pi-ask-user@1", "evil-npm:pi-ask-user"]) expect(admitTool("ask_user", ask({ source }), list).kind).toBe("refuse");
	});
});

describe("/guard admit: the entry it would write (T23 P2.5)", () => {
	const AGENT = "/home/dev/.pi/agent";
	test.each([
		["ask_user", { path: `${AGENT}/npm/node_modules/pi-ask-user/index.ts`, source: "npm:pi-ask-user@1.0.0+x", scope: "user", origin: "package" }, "plain"],
		["bash", { path: "/home/dev/src/my-bash/index.ts", source: "local", scope: "temporary", origin: "top-level" }, "gated"],
	] as const)("%s: the entry parses back and, once read, admits exactly that tool in its role", (name, sourceInfo, role) => {
		const info = { name, sourceInfo };
		const e = admitEntryFor(name, info, AGENT);
		expect("entry" in e && e.entry.role).toBe(role);
		if (!("entry" in e)) return;
		const parsed = parseAdmitEntries([e.entry]);
		expect(parsed.warnings).toEqual([]);
		const list = admitList(parsed.entries, AGENT, true);
		expect(admitTool(name, info, list).kind).toBe(role === "plain" ? "admit" : "gate");
		expect(admitTool(name, { name, sourceInfo: { ...sourceInfo, source: `${sourceInfo.source}x` } }, list).kind).toBe("refuse");
	});
	test("no entry for a built-in, job_run, a project-scope tool or a tool with no recorded facts", () => {
		expect(admitEntryFor("read", { name: "read", sourceInfo: { path: "builtin:read", source: "builtin" } }, AGENT)).toEqual({ why: expect.stringContaining("pi's built-in") });
		expect(admitEntryFor("job_run", { name: "job_run", sourceInfo: { path: "/x/i.ts", source: "local", scope: "user", origin: "package" } }, AGENT)).toEqual({ why: expect.stringContaining("refused by name") });
		expect(admitEntryFor("x", { name: "x", sourceInfo: { path: "/p/.pi/x.ts", source: "local", scope: "project", origin: "top-level" } }, AGENT)).toEqual({ why: expect.stringContaining("cannot be admitted") });
		expect(admitEntryFor("x", { name: "x" }, AGENT)).toEqual({ why: expect.stringContaining("records no") });
	});
});

describe("jobFormWhy: the lifetime forms whose processes stay in the box (T24 D4, review G1 F1)", () => {
	const job = (cmd: string) => jobFormWhy(parseCommand(cmd, env.root, env));
	test.each(["sleep 9 &", "(sleep 9 &)", "nohup make watch", "nohup make watch > /tmp/w.log 2>&1 &", "x & disown", "coproc cat", "diff <(a) <(b)", "sudo -b pnpm dev"])("%s is a job form, with the outlivesWhy text", (cmd) => {
		const p = parseCommand(cmd, env.root, env);
		expect(jobFormWhy(p)).toBe(outlivesWhy(p) as string);
	});
	test.each(["setsid x", "setsid rm -rf /", "daemonize x", "crontab f", "at now", "launchctl load x", "systemctl start x", "brew services start x", "git maintenance start", "tmux new -d", "screen -dm x", "sleep 9 & launchctl load x", "nohup setsid x &", "ls", "make"])("%s is not", (cmd) => {
		expect(job(cmd)).toBeUndefined();
	});
	test("only disown of the service starts stays in the box", () => {
		expect([...IN_BOX_STARTS]).toEqual(["disown"]);
	});
	test("remoteLifetimeWhy names the host; a local form is not remote", () => {
		const prep = (command: string) => prepare({ tool: "bash", input: { command } }, { env, cwd: env.root });
		expect(remoteLifetimeWhy(prep("ssh h 'sleep 9 &'"))).toBe("on h: starts a background job (`&`, `sudo -b` or a process substitution), which a trailing `wait` does not prove joined");
		expect(remoteLifetimeWhy(prep("sleep 9 &"))).toBeUndefined();
		expect(remoteLifetimeWhy(prep("sleep 1 & ssh h 'nohup x'"))).toBe("on h: runs a command under nohup");
	});
});
