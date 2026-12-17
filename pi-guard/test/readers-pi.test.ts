import { afterAll, beforeAll, describe, expect, mock, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { configuredHidden, fixedHidden } from "../src/box/policy.ts";
import { filterReaderOutput, type HiddenLists } from "../src/readers.ts";

// Review F4: pi's grep prints a file under a folder named "..x" by its basename, and every backslash as a slash. These
// tests run pi's own grep tool (pi 1.5.2, grep.js), so the filter meets the text pi really prints. A fixture home only:
// rg comes from PATH (ensureTool is replaced, so nothing is downloaded and no ~/.pi/agent/bin is looked at).
const rg = Bun.which("rg");
const PI = path.join(import.meta.dir, "../node_modules/@earendil-works/pi-coding-agent/dist");
const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-readers-pi-")));
const saved = { dir: process.env.PI_CODING_AGENT_DIR, offline: process.env.PI_OFFLINE };
type Grep = { execute: (id: string, p: Record<string, unknown>, s?: AbortSignal, u?: unknown, c?: unknown) => Promise<{ content: { text: string }[] }> };
let grepTool: (cwd: string) => Grep;

const put = (rel: string, text: string) => {
	const p = path.join(home, rel);
	fs.mkdirSync(path.dirname(p), { recursive: true });
	fs.writeFileSync(p, text);
	return p;
};

beforeAll(async () => {
	process.env.PI_CODING_AGENT_DIR = path.join(home, ".pi-agent");
	process.env.PI_OFFLINE = "1";
	mock.module(path.join(PI, "utils/tools-manager.js"), () => ({ ensureTool: async (t: string) => Bun.which(t) ?? undefined, getToolPath: (t: string) => Bun.which(t) }));
	const mod = (await import(path.join(PI, "core/tools/grep.js"))) as { createGrepToolDefinition: (cwd: string) => Grep };
	grepTool = mod.createGrepToolDefinition;
});
afterAll(() => {
	if (saved.dir === undefined) delete process.env.PI_CODING_AGENT_DIR;
	else process.env.PI_CODING_AGENT_DIR = saved.dir;
	if (saved.offline === undefined) delete process.env.PI_OFFLINE;
	else process.env.PI_OFFLINE = saved.offline;
	fs.rmSync(home, { recursive: true, force: true });
});

async function piGrep(root: string): Promise<string> {
	const r = await grepTool(root).execute("t", { pattern: "K=" }, undefined, undefined, { cwd: root });
	return r.content.map((b) => b.text).join("\n");
}

function setup(proj: string, credentialEnv: Record<string, string>) {
	const env = { root: proj, home, cdpath: false, credentialEnv };
	const lists: HiddenLists = { fixed: fixedHidden(env), configured: configuredHidden(env, credentialEnv) };
	return { env, lists };
}

describe.skipIf(!rg)("review F4: the filter reads grep's lines as pi prints them", () => {
	test("a credential file in a folder named ..vault: pi prints its basename, and the line still goes", async () => {
		const proj = path.join(home, "p1");
		const creds = put("p1/..vault/private.txt", "K=hidden-a\n");
		put("p1/src/v.ts", "K=visible\n");
		const { env, lists } = setup(proj, { AWS_SHARED_CREDENTIALS_FILE: creds });
		const raw = await piGrep(proj);
		expect(raw).toContain("private.txt:1: K=hidden-a");
		expect(raw).not.toContain("..vault");
		expect(filterReaderOutput("grep", raw, proj, lists, env).text).toBe("src/v.ts:1: K=visible");
	});

	test("a credential file whose name holds a backslash: pi prints a slash, and the line still goes", async () => {
		const proj = path.join(home, "p2");
		const creds = put("p2/cre\\ds.ini", "K=hidden-b\n");
		put("p2/id_rsa\\backup", "K=hidden-c\n");
		put("p2/src/v.ts", "K=visible\n");
		const { env, lists } = setup(proj, { AWS_SHARED_CREDENTIALS_FILE: creds });
		const raw = await piGrep(proj);
		expect(raw).toContain("cre/ds.ini:1: K=hidden-b");
		expect(raw).toContain("id_rsa/backup:1: K=hidden-c");
		expect(filterReaderOutput("grep", raw, proj, lists, env).text).toBe("src/v.ts:1: K=visible");
	});

	test("a file name with a newline in a hidden folder: neither half of its line stays", async () => {
		const proj = path.join(home, "p3");
		put("p3/dk/a\nb", "K=hidden-d\n");
		put("p3/src/v.ts", "K=visible\n");
		const { env, lists } = setup(proj, { DOCKER_CONFIG: path.join(proj, "dk") });
		const raw = await piGrep(proj);
		expect(raw).toContain("b:1: K=hidden-d");
		const out = filterReaderOutput("grep", raw, proj, lists, env).text;
		expect(out).not.toContain("hidden-d");
		expect(out).toBe("src/v.ts:1: K=visible");
	});

	test("a search that matched only those files gives pi's own no-match text", async () => {
		const proj = path.join(home, "p4");
		const creds = put("p4/..vault/private.txt", "K=hidden-e\n");
		const { env, lists } = setup(proj, { AWS_SHARED_CREDENTIALS_FILE: creds });
		const raw = await piGrep(proj);
		put("p5/plain.txt", "nothing here\n");
		const none = await piGrep(path.join(home, "p5"));
		expect(none).toBe("No matches found");
		expect(filterReaderOutput("grep", raw, proj, lists, env).text).toBe(none);
	});
});
