import { describe, expect, test } from "bun:test";
import { admitTool, ATTESTED, attestedOf, BUILTIN_READERS, lifetimeWhy, outlivesWhy, type ToolIdentity } from "../src/admit.ts";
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
	const sandbox = (name: string, over: Partial<NonNullable<ToolIdentity["sourceInfo"]>> = {}): ToolIdentity => ({ name, sourceInfo: { path: PATH, source: "npm:pi-better-sandbox", scope: "user", origin: "package", ...over } });
	test("its read is admitted and its bash, edit, write are gated, unpinned (Mac) or pinned (oma)", () => {
		for (const source of ["npm:pi-better-sandbox", "npm:pi-better-sandbox@0.14.0"]) {
			expect(admitTool("read", sandbox("read", { source }), AGENT)).toEqual({ kind: "admit" });
			for (const name of ["bash", "edit", "write"]) expect(admitTool(name, sandbox(name, { source }), AGENT)).toEqual({ kind: "gate" });
		}
	});
	test("its other tools are refused, with the built-in way to do the same", () => {
		const r = (name: string) => admitTool(name, sandbox(name), AGENT);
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
		const a = admitTool("bash", sandbox("bash", over), AGENT);
		expect(a.kind).toBe("refuse");
		expect(a.kind === "refuse" && a.reason).toContain("is not pi's built-in bash");
	});
	test("no agent dir, or an identity under another name, is never attested (fails closed)", () => {
		expect(admitTool("bash", sandbox("bash")).kind).toBe("refuse");
		expect(admitTool("bash", sandbox("read"), AGENT).kind).toBe("refuse");
		expect(attestedOf(sandbox("bash"), "/home/other/.pi/agent")).toBeUndefined();
	});
	test("the table only gives built-in roles of the same name", () => {
		for (const p of ATTESTED) {
			for (const n of p.admit) expect(BUILTIN_READERS.has(n)).toBe(true);
			for (const n of p.gate) expect(["bash", "edit", "write"]).toContain(n);
		}
	});
});
