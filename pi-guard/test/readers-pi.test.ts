import { afterAll, beforeAll, describe, expect, mock, test } from "bun:test";
import fc from "fast-check";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { configuredHidden, fixedHidden } from "../src/box/policy.ts";
import { filterReaderOutput, type HiddenLists, NO_MATCH } from "../src/readers.ts";

// Review F4: pi's grep prints a file under a folder named "..x" by its basename, and every backslash as a slash. These
// tests run pi's own grep tool (pi 1.5.2, grep.js), so the filter meets the text pi really prints. A fixture home only:
// rg comes from PATH (ensureTool is replaced, so nothing is downloaded and no ~/.pi/agent/bin is looked at).
const rg = Bun.which("rg");
const fd = Bun.which("fd");
const PI = path.join(import.meta.dir, "../node_modules/@earendil-works/pi-coding-agent/dist");
const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-readers-pi-")));
const saved = { dir: process.env.PI_CODING_AGENT_DIR, offline: process.env.PI_OFFLINE };
type Grep = { execute: (id: string, p: Record<string, unknown>, s?: AbortSignal, u?: unknown, c?: unknown) => Promise<{ content: { text: string }[] }> };
let grepTool: (cwd: string) => Grep;
let findTool: (cwd: string) => Grep;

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
	findTool = ((await import(path.join(PI, "core/tools/find.js"))) as { createFindToolDefinition: (cwd: string) => Grep }).createFindToolDefinition;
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

async function piRun(tool: "grep" | "find", root: string, limit?: number): Promise<string> {
	const params = tool === "grep" ? { pattern: "K=", ...(limit ? { limit } : {}) } : { pattern: "**", ...(limit ? { limit } : {}) };
	const r = await (tool === "grep" ? grepTool : findTool)(root).execute("t", params, undefined, undefined, { cwd: root });
	return r.content.map((b) => b.text).join("\n");
}

describe.skipIf(!rg)("Gemini review G3 and newline names: pi's own grep output", () => {
	test("a hidden file named a\\n\\n[b whose line ends in ], and one named a:3: b\\nc: no line of either stays", async () => {
		const proj = path.join(home, "p6");
		put("p6/dk/a\n\n[b", "K=hidden-f]\n");
		put("p6/dk/a:3: b\nc", "K=hidden-g\n");
		put("p6/src/v.ts", "K=visible\n");
		const { env, lists } = setup(proj, { DOCKER_CONFIG: path.join(proj, "dk") });
		const raw = await piGrep(proj);
		expect(raw).toContain("[b:1: K=hidden-f]");
		expect(raw).toContain("c:1: K=hidden-g");
		expect(filterReaderOutput("grep", raw, proj, lists, env).text).toBe("src/v.ts:1: K=visible");
		fs.rmSync(path.join(proj, "src"), { recursive: true });
		expect(filterReaderOutput("grep", await piGrep(proj), proj, lists, env).text).toBe("No matches found");
	});
});

// SPEC-boundary V35, B29 (Gemini review, tests item 2): the file names the per-line property in props.test.ts does not make.
// Files on disk, read by pi's own grep and find, whose names hold newlines, grep separators, backslashes and pi's notice
// opening, in folders named "..x"; credential paths spelled through the real home while the root is spelled as given. The
// oracle knows only which file is hidden and a marker each file holds in its name and its text.
describe.skipIf(!rg || !fd)("V35 property: names pi prints across lines, as basenames or with slashes", () => {
	const BASES = [
		{ name: (m: string) => `v${m}`, secret: false },
		{ name: (m: string) => `a${m}:3: b`, secret: false },
		{ name: (m: string) => `c${m}-2- d`, secret: false },
		{ name: (m: string) => `e${m}\\f`, secret: false },
		{ name: (m: string) => `.env.${m}`, secret: true },
		{ name: (m: string) => `id_rsa${m}`, secret: true },
		{ name: (m: string) => `k${m}.pem`, secret: true },
	];
	const TAILS = ["", "\nc", "\n\n[b", "\n\n[50.0KB limit reached", ":1: z\nq", "\n\n[1 matches limit reached. Use limit=2 for more, or refine pattern"];
	const entry = fc.record({ dir: fc.constantFrom("src", "dk", "..x", ""), base: fc.nat(BASES.length - 1), tail: fc.nat(TAILS.length - 1) });
	let run = 0;
	test("no hidden file's marker stays, all hidden reads as no match, and plain visible lines stay", async () => {
		const seen = { none: 0, mixed: 0, newline: 0 };
		await fc.assert(
			fc.asyncProperty(fc.constantFrom<"grep" | "find">("grep", "find"), fc.array(entry, { minLength: 1, maxLength: 6 }), fc.boolean(), fc.boolean(), fc.option(fc.integer({ min: 1, max: 4 }), { nil: undefined }), async (tool, es, slashed, inDots, limit) => {
				const proj = path.join(home, `prop-${run++}`);
				const real = () => fs.realpathSync(proj);
				fs.mkdirSync(proj, { recursive: true });
				try {
					const files: { rel: string; marker: string; hidden: boolean; plain: boolean }[] = [];
					for (const [i, e] of es.entries()) {
						const b = BASES[e.base];
						const marker = `Q${i}Z`;
						const name = b.name(marker) + (b.secret ? "" : TAILS[e.tail]);
						const rel = e.dir ? `${e.dir}/${name}` : name;
						files.push({ rel, marker, hidden: e.dir === "dk" || b.secret, plain: e.dir === "src" && !b.secret && !/[\n\\]/.test(name) });
					}
					// Credential paths given through the real home (the root is spelled through /var on macOS): one with a backslash, one in a "..x" folder.
					if (slashed) files.push({ rel: "cre\\Q90Zds.ini", marker: "Q90Z", hidden: true, plain: false });
					if (inDots) files.push({ rel: "..x/Q91Zconf", marker: "Q91Z", hidden: true, plain: false });
					fs.mkdirSync(path.join(proj, "dk"), { recursive: true });
					for (const f of files) {
						fs.mkdirSync(path.dirname(path.join(proj, f.rel)), { recursive: true });
						fs.writeFileSync(path.join(proj, f.rel), `K=${f.marker}]\n`);
					}
					const ce: Record<string, string> = { DOCKER_CONFIG: path.join(real(), "dk") };
					if (slashed) ce.AWS_SHARED_CREDENTIALS_FILE = path.join(real(), "cre\\Q90Zds.ini");
					if (inDots) ce.AWS_CONFIG_FILE = path.join(real(), "..x/Q91Zconf");
					const { env, lists } = setup(proj, ce);
					const raw = await piRun(tool, proj, limit);
					const out = filterReaderOutput(tool, raw, proj, lists, env).text;
					for (const f of files) if (f.hidden && out.includes(f.marker)) throw new Error(`${tool} leaks ${JSON.stringify(f.rel)}: ${JSON.stringify(raw)} -> ${JSON.stringify(out)}`);
					for (const f of files) if (f.plain && raw.includes(f.marker) && !out.includes(f.marker)) throw new Error(`${tool} lost ${JSON.stringify(f.rel)}: ${JSON.stringify(raw)} -> ${JSON.stringify(out)}`);
					// Every file hidden, and for find no visible folder either: the result is pi's own no-match text.
					const dirs = tool === "find" && files.some((f) => !f.hidden || f.rel.startsWith("..x/") || f.rel.startsWith("src/"));
					if (files.every((f) => f.hidden) && !dirs && out !== NO_MATCH[tool]) throw new Error(`${tool} all hidden: ${JSON.stringify(raw)} -> ${JSON.stringify(out)}`);
					// pi's limit notice for the limit this run passed (no run comes near the byte cap).
					const limitNotice = limit ? `\n\n[${limit} ${tool === "grep" ? "matches" : "results"} limit reached. Use limit=${limit * 2} for more, or refine pattern]` : undefined;
					const notice = limitNotice && raw.endsWith(limitNotice) ? limitNotice : undefined;
					if (notice && out !== NO_MATCH[tool] && files.some((f) => f.plain && out.includes(f.marker)) && !out.endsWith(notice)) throw new Error(`${tool} lost the notice: ${JSON.stringify(raw)} -> ${JSON.stringify(out)}`);
					if (out === NO_MATCH[tool]) seen.none++;
					else if (out !== raw) seen.mixed++;
					if (files.some((f) => f.hidden && f.rel.includes("\n"))) seen.newline++;
					return true;
				} finally {
					fs.rmSync(proj, { recursive: true, force: true });
				}
			}),
			{ numRuns: Math.min(Number(process.env.PROPS_RUNS ?? 200), 400) },
		);
		expect(seen.none).toBeGreaterThan(0);
		expect(seen.mixed).toBeGreaterThan(0);
		expect(seen.newline).toBeGreaterThan(0);
	}, 120_000);
});

describe.skipIf(!rg || !fd)("Gemini review 2, G2-2: configured credential files under a folder named ..x", () => {
	test("grep: a credential file ..vault/cre\\ds.ini pi prints by its basename goes, also when its path is spelled through /System/Volumes/Data", async () => {
		const proj = path.join(home, "p8");
		const creds = put("p8/..vault/cre\\ds.ini", "K=SECRET-x\n");
		put("p8/src/v.ts", "K=visible\n");
		const raw = await piGrep(proj);
		// pi 1.5.2 formatPath: a path under ".." is printed by its basename, backslash kept (only the relative form gets slashes).
		expect(raw).toContain("cre\\ds.ini:1: K=SECRET-x");
		for (const spelled of [creds, path.join("/System/Volumes/Data", creds)]) {
			const { env, lists } = setup(proj, { AWS_SHARED_CREDENTIALS_FILE: spelled });
			expect([spelled, filterReaderOutput("grep", raw, proj, lists, env).text]).toEqual([spelled, "src/v.ts:1: K=visible"]);
		}
	});

	test("find: neither line of a credential file ..vault/notes<newline>key.txt stays", async () => {
		const proj = path.join(home, "p9");
		const creds = put("p9/..vault/notes\nkey.txt", "K=SECRET-y\n");
		put("p9/src/v.ts", "K=visible\n");
		const raw = await piRun("find", proj);
		expect(raw.split("\n")).toContain("key.txt");
		for (const spelled of [creds, path.join("/System/Volumes/Data", creds)]) {
			const { env, lists } = setup(proj, { AWS_SHARED_CREDENTIALS_FILE: spelled });
			const out = filterReaderOutput("find", raw, proj, lists, env).text.split("\n");
			expect([spelled, out.filter((l) => l.includes("notes") || l.includes("key.txt"))]).toEqual([spelled, []]);
			expect(out).toContain("src/v.ts");
		}
	});

	test("grep and find: no line of a credential file stays whatever ..x folder, newline or backslash its path holds", async () => {
		for (const [i, rel] of ["..n\nx/key.txt", "..n\nx/cre\\ds.ini", "a/..b\nc/d.txt", "..q\\r/s.txt"].entries()) {
			const proj = path.join(home, `p10-${i}`);
			const creds = put(`p10-${i}/${rel}`, "K=SECRET-z\n");
			put(`p10-${i}/src/v.ts`, "K=visible\n");
			const { env, lists } = setup(proj, { AWS_SHARED_CREDENTIALS_FILE: creds });
			expect([rel, filterReaderOutput("grep", await piRun("grep", proj), proj, lists, env).text]).toEqual([rel, "src/v.ts:1: K=visible"]);
			const found = filterReaderOutput("find", await piRun("find", proj), proj, lists, env).text.split("\n");
			expect([rel, found.filter((l) => /key\.txt|ds\.ini|d\.txt|s\.txt|^x\/|^c\//.test(l))]).toEqual([rel, []]);
		}
	});
});
