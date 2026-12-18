import { afterAll, describe, expect, spyOn, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { configuredHidden, fixedHidden } from "../src/box/policy.ts";
import { filterReaderOutput, grepHits, type HiddenLists, readerRefusal, readerRoot } from "../src/readers.ts";

const NO_GREP = "No matches found";
const NO_FIND = "No files found matching pattern";

// SPEC-boundary V35 (T21 stage), SPEC-decidable B29: grep, find and ls follow the hidden list. Fixture home only: the
// files hold placeholder text, and no test opens a real credential file.
const home = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-readers-"));
const proj = path.join(home, "proj");
const put = (rel: string) => {
	const p = path.join(home, rel);
	fs.mkdirSync(path.dirname(p), { recursive: true });
	fs.writeFileSync(p, "placeholder\n");
	return p;
};
for (const f of [".ssh/id_ed25519", ".aws/credentials", "proj/.env", "proj/src/a.ts", ".pi/agent/skills/x/SKILL.md", ".pi/agent/sessions/s.jsonl"]) put(f);
const env = { root: proj, home, cdpath: false };
const lists: HiddenLists = { fixed: fixedHidden(env), configured: configuredHidden(env, {}) };
afterAll(() => fs.rmSync(home, { recursive: true, force: true }));

describe("SPEC-boundary V35, B29: reader roots", () => {
	test("a root at or under a hidden entry, or a secret file, is refused for every reader", () => {
		for (const tool of ["grep", "find", "ls"] as const) {
			for (const root of [path.join(home, ".ssh"), path.join(home, ".ssh/id_ed25519"), path.join(home, ".aws"), path.join(proj, ".env")]) {
				expect(readerRefusal(tool, root, lists, env)).toContain("hidden");
			}
		}
	});

	test("grep of ~/.cargo/credentials.toml is refused", () => {
		const creds = put(".cargo/credentials.toml");
		expect(readerRefusal("grep", creds, lists, env)).toContain("hidden");
	});

	test("a root above a fixed hidden entry refuses grep only", () => {
		expect(readerRefusal("grep", home, lists, env)).toMatch(/narrower/);
		expect(readerRefusal("find", home, lists, env)).toBeUndefined();
		expect(readerRefusal("ls", home, lists, env)).toBeUndefined();
	});

	test("pi's skill folder stays readable, the rest of ~/.pi does not", () => {
		const skills = path.join(home, ".pi/agent/skills");
		expect(readerRefusal("ls", skills, lists, env)).toBeUndefined();
		expect(readerRefusal("grep", skills, lists, env)).toBeUndefined();
		expect(readerRefusal("grep", path.join(home, ".pi/agent/sessions"), lists, env)).toContain("hidden");
		expect(readerRefusal("grep", path.join(home, ".pi/agent"), lists, env)).toContain("hidden");
	});

	test("a symlink inside the skill folder that points into a hidden entry is refused by its real path", () => {
		const keys = path.join(home, ".pi/agent/skills/keys");
		fs.symlinkSync(path.join(home, ".ssh"), keys);
		for (const tool of ["grep", "find", "ls"] as const) expect(readerRefusal(tool, keys, lists, env)).toContain("hidden");
	});

	test("review F6: a link from the project to the skill folder is refused: only a root spelled under it is spared", () => {
		const link = path.join(proj, "to-skills");
		fs.symlinkSync(path.join(home, ".pi/agent/skills"), link);
		for (const tool of ["grep", "find", "ls"] as const) expect(readerRefusal(tool, link, lists, env)).toContain("hidden");
	});

	test("a symlink into a hidden folder is refused by its real path", () => {
		const keys = path.join(proj, "keys");
		fs.symlinkSync(path.join(home, ".ssh"), keys);
		expect(readerRefusal("ls", keys, lists, env)).toContain("hidden");
		expect(readerRefusal("ls", fs.realpathSync.native(keys), lists, env)).toContain("hidden");
	});

	test("a project root is no reader's concern: it runs, and its .env lines are filtered", () => {
		for (const tool of ["grep", "find", "ls"] as const) expect(readerRefusal(tool, proj, lists, env)).toBeUndefined();
	});

	test("a credential env path inside the project is filtered, not a reason to refuse the project", () => {
		const creds = path.join(proj, "creds.ini");
		fs.writeFileSync(creds, "placeholder\n");
		const withCreds: HiddenLists = { fixed: lists.fixed, configured: configuredHidden(env, { AWS_SHARED_CREDENTIALS_FILE: creds }) };
		const credEnv = { ...env, credentialEnv: { AWS_SHARED_CREDENTIALS_FILE: creds } };
		expect(readerRefusal("grep", proj, withCreds, credEnv)).toBeUndefined();
		expect(filterReaderOutput("grep", "creds.ini:1: k", proj, withCreds, credEnv).dropped).toBe(1);
		expect(readerRefusal("grep", creds, withCreds, credEnv)).toContain("hidden");
	});

	test("readerRoot resolves as read does", () => {
		expect(readerRoot({}, proj, home)).toBe(proj);
		expect(readerRoot({ path: "~/.ssh" }, proj, home)).toBe(path.join(home, ".ssh"));
		expect(readerRoot({ path: "@src" }, proj, home)).toBe(path.join(proj, "src"));
	});
});

describe("SPEC-boundary V35, B29: reader results lose their hidden lines", () => {
	test("find drops paths in hidden entries and secret-named files", () => {
		expect(filterReaderOutput("find", ".ssh/id_ed25519\nproj/.env\nproj/src/a.ts\n", home, lists, env)).toEqual({
			text: "proj/src/a.ts\n",
			dropped: 2,
		});
	});

	test("grep drops match and context lines from hidden files", () => {
		expect(filterReaderOutput("grep", ".env:1: K=v\n.env-2- X=y\nsrc/a.ts:3: K\n", proj, lists, env)).toEqual({
			text: "src/a.ts:3: K\n",
			dropped: 2,
		});
	});

	test("grep with a single-file root keeps its lines", () => {
		expect(filterReaderOutput("grep", "a.ts:3: K\n", path.join(proj, "src/a.ts"), lists, env)).toEqual({ text: "a.ts:3: K\n", dropped: 0 });
	});

	test("a line that reads two ways goes when either reading is hidden", () => {
		expect(filterReaderOutput("grep", ".env-2- x:3: y\n", proj, lists, env).dropped).toBe(1);
	});

	test("pi's notice lines stay", () => {
		const text = "src/a.ts:1: K\n\n[100 matches limit reached. Use limit=200 for more, or refine pattern]";
		expect(filterReaderOutput("grep", text, proj, lists, env)).toEqual({ text, dropped: 0 });
	});

	test("grepHits reads match and context lines", () => {
		expect(grepHits(".env:1: KEY=1\nsrc/a.ts-2- x\n", proj)).toEqual([path.join(proj, ".env"), path.join(proj, "src/a.ts")]);
		const single = path.join(proj, "src/a.ts");
		expect(grepHits("a.ts:3: K\n", single)).toEqual([single]);
	});
});

describe("review F5: a search that matched only hidden files reads as no match", () => {
	test("grep: pi's no-match text, its notice gone too", () => {
		expect(filterReaderOutput("grep", ".env:1: K=v\n.env-2- X=y", proj, lists, env)).toEqual({ text: NO_GREP, dropped: 2 });
		expect(filterReaderOutput("grep", ".env:1: K=v\n\n[100 matches limit reached. Use limit=200 for more, or refine pattern]", proj, lists, env)).toEqual({ text: NO_GREP, dropped: 1 });
	});

	test("find: pi's no-match text", () => {
		expect(filterReaderOutput("find", ".ssh/id_ed25519\nproj/.env", home, lists, env)).toEqual({ text: NO_FIND, dropped: 2 });
	});

	test("visible lines and pi's notice stay as they were, with no note of what went", () => {
		const notice = "\n\n[100 matches limit reached. Use limit=200 for more, or refine pattern]";
		expect(filterReaderOutput("grep", `.env:1: K=v\nsrc/a.ts:1: K${notice}`, proj, lists, env)).toEqual({ text: `src/a.ts:1: K${notice}`, dropped: 1 });
		expect(filterReaderOutput("grep", NO_GREP, proj, lists, env)).toEqual({ text: NO_GREP, dropped: 0 });
		expect(filterReaderOutput("find", NO_FIND, proj, lists, env)).toEqual({ text: NO_FIND, dropped: 0 });
	});
});

describe("review F6: the skill folder spares only itself", () => {
	const mkHome = (tag: string) => {
		const h = fs.mkdtempSync(path.join(os.tmpdir(), `pi-guard-skills-${tag}-`));
		fs.mkdirSync(path.join(h, ".pi/agent/sessions"), { recursive: true });
		fs.writeFileSync(path.join(h, ".pi/agent/sessions/s.jsonl"), "{}\n");
		const e = { root: path.join(h, "proj"), home: h, cdpath: false };
		return { h, e, l: { fixed: fixedHidden(e), configured: configuredHidden(e, {}) } as HiddenLists };
	};
	const made: string[] = [];
	afterAll(() => {
		for (const d of made) fs.rmSync(d, { recursive: true, force: true });
	});

	test("a skill folder that is a link to ~/.pi/agent/sessions exempts neither", () => {
		const { h, e, l } = mkHome("sessions");
		made.push(h);
		fs.symlinkSync(path.join(h, ".pi/agent/sessions"), path.join(h, ".pi/agent/skills"));
		for (const tool of ["grep", "find", "ls"] as const) {
			expect(readerRefusal(tool, path.join(h, ".pi/agent/skills"), l, e)).toContain("hidden");
			expect(readerRefusal(tool, path.join(h, ".pi/agent/sessions"), l, e)).toContain("hidden");
		}
		expect(filterReaderOutput("find", "s.jsonl", path.join(h, ".pi/agent/skills"), l, e).dropped).toBe(1);
	});

	test("a skill folder that is a link to a repo outside ~/.pi stays readable", () => {
		const { h, e, l } = mkHome("repo");
		made.push(h);
		fs.mkdirSync(path.join(h, "code/skills/x"), { recursive: true });
		fs.writeFileSync(path.join(h, "code/skills/x/SKILL.md"), "# x\n");
		fs.symlinkSync(path.join(h, "code/skills"), path.join(h, ".pi/agent/skills"));
		for (const tool of ["grep", "find", "ls"] as const) expect(readerRefusal(tool, path.join(h, ".pi/agent/skills"), l, e)).toBeUndefined();
		expect(filterReaderOutput("grep", "x/SKILL.md:1: # x", path.join(h, ".pi/agent/skills"), l, e).dropped).toBe(0);
		expect(readerRefusal("grep", path.join(h, ".pi/agent/sessions"), l, e)).toContain("hidden");
	});
});

describe("review F7: no reader check throws", () => {
	const long = `/${"a".repeat(300)}/b`;
	test("an overlong root, its result and its hits do not throw", () => {
		for (const tool of ["grep", "find", "ls"] as const) expect(() => readerRefusal(tool, long, lists, env)).not.toThrow();
		expect(() => filterReaderOutput("grep", "b:1: x", long, lists, env)).not.toThrow();
		expect(() => filterReaderOutput("find", "b", long, lists, env)).not.toThrow();
		expect(() => grepHits("b:1: x", long)).not.toThrow();
	});
});

describe("review F13: the filter's file system work is bounded", () => {
	test("1000 identical grep lines cost a small constant number of realpath calls", () => {
		const native = spyOn(fs.realpathSync, "native");
		try {
			const text = Array.from({ length: 1000 }, () => "src/a.ts:1: K").join("\n");
			native.mockClear();
			filterReaderOutput("grep", text, proj, lists, env);
			grepHits(text, proj);
			expect(native.mock.calls.length).toBeLessThanOrEqual(10);
		} finally {
			native.mockRestore();
		}
	});
});


describe("Gemini review G1, G3, G4 and newline names (T21): the filter fails closed", () => {
	// A credential folder inside the project, as DOCKER_CONFIG can name one: its lines are filtered (a grep at or above it
	// is refused, Codex review 2, C6: test/codex-review2.test.ts; these tests call the filter directly).
	const ce = { DOCKER_CONFIG: path.join(proj, "dk") };
	const cenv = { ...env, credentialEnv: ce };
	const clists: HiddenLists = { fixed: fixedHidden(cenv), configured: configuredHidden(cenv, ce) };
	const grep = (text: string, root = proj) => filterReaderOutput("grep", text, root, clists, cenv).text;
	const find = (text: string, root = proj) => filterReaderOutput("find", text, root, clists, cenv).text;
	const LIMIT = "\n\n[100 matches limit reached. Use limit=200 for more, or refine pattern]";

	test("G1: a file:// path with a host gives no root", () => {
		expect(readerRoot({ path: "file://../../.config/rclone" }, proj, home)).toBeUndefined();
	});

	test("G3: a hidden file named a\\n\\n[b whose line ends in ] is not pi's notice", () => {
		expect(grep("dk/a\n\n[b:1: TOKEN=secret]")).toBe(NO_GREP);
		expect(grep("src/a.ts:1: ok\ndk/a\n\n[b:1: TOKEN=secret]")).toBe("src/a.ts:1: ok");
		// A plain .env, in a folder whose name holds the notice's start.
		expect(grep("a\n\n[b/.env:1: TOKEN=secret]")).toBe(NO_GREP);
		expect(grep("src/a.ts:1: ok\na\n\n[b/.env:1: TOKEN=secret]")).toBe("src/a.ts:1: ok");
	});

	test("G3: pi's real notices are kept after a visible line, and near misses are not notices", () => {
		expect(grep(`src/a.ts:1: ok\n.env:1: K${LIMIT}`)).toBe(`src/a.ts:1: ok${LIMIT}`);
		for (const n of ["[50.0KB limit reached]", "[Some lines truncated to 500 chars. Use read tool to see full lines]", "[7 matches limit reached. Use limit=14 for more, or refine pattern. 50.0KB limit reached. Some lines truncated to 500 chars. Use read tool to see full lines]"]) {
			expect(grep(`src/a.ts:1: ok\n.env:1: K\n\n${n}`)).toBe(`src/a.ts:1: ok\n\n${n}`);
		}
		expect(find(`src/a.ts\n.env\n\n[1000 results limit reached]`)).toBe("src/a.ts\n\n[1000 results limit reached]");
		expect(find(`src/a.ts\n.env\n\n[9 results limit reached. Use limit=18 for more, or refine pattern. 50.0KB limit reached]`)).toBe("src/a.ts\n\n[9 results limit reached. Use limit=18 for more, or refine pattern. 50.0KB limit reached]");
		// Wrong doubling, a find notice on grep, a grep separator inside: each is a file name, so its line goes.
		for (const n of ["[100 matches limit reached. Use limit=300 for more, or refine pattern]", "[1000 results limit reached]", "[50.0KB limit reached:1: x]", "[b:1: TOKEN=secret]"]) {
			expect(grep(`src/a.ts:1: ok\ndk/a\n\n${n}`)).toBe("src/a.ts:1: ok");
		}
	});

	test("G3: the notice strings are pi's own (grep.js, find.js, truncate.js)", async () => {
		const dir = path.join(import.meta.dir, "../node_modules/@earendil-works/pi-coding-agent/dist/core/tools");
		const t = (await import(path.join(dir, "truncate.js"))) as { formatSize: (n: number) => string; DEFAULT_MAX_BYTES: number; GREP_MAX_LINE_LENGTH: number };
		expect(t.formatSize(t.DEFAULT_MAX_BYTES)).toBe("50.0KB");
		expect(t.GREP_MAX_LINE_LENGTH).toBe(500);
		const g = fs.readFileSync(path.join(dir, "grep.js"), "utf8");
		const f = fs.readFileSync(path.join(dir, "find.js"), "utf8");
		for (const s of ["`${effectiveLimit} matches limit reached. Use limit=${effectiveLimit * 2} for more, or refine pattern`", "`${formatSize(DEFAULT_MAX_BYTES)} limit reached`", "`Some lines truncated to ${GREP_MAX_LINE_LENGTH} chars. Use read tool to see full lines`", 'output += `\\n\\n[${notices.join(". ")}]`']) expect(g).toContain(s);
		for (const s of ["`${effectiveLimit} results limit reached`", "`${effectiveLimit} results limit reached. Use limit=${effectiveLimit * 2} for more, or refine pattern`", "`${formatSize(DEFAULT_MAX_BYTES)} limit reached`", 'resultOutput += `\\n\\n[${notices.join(". ")}]`']) expect(f).toContain(s);
		expect(g.match(/notices\.push\(/g)?.length).toBe(3);
		expect(f.match(/notices\.push\(/g)?.length).toBe(4);
	});

	test("a hidden name with a separator before its newline: the rest of the name is no visible line", () => {
		expect(grep("dk/a:3: b\nc:1: TOKEN=s1")).toBe(NO_GREP);
		expect(grep("src/a.ts:1: ok\ndk/a:3: b\nc:1: TOKEN=s1")).toBe("src/a.ts:1: ok");
		expect(find("dk/a:3: b\nc")).toBe(NO_FIND);
		expect(find("dk/x\n\n[y]")).toBe(NO_FIND);
		expect(find("src/a.ts\ndk/a\nb")).toBe("src/a.ts");
		// A visible line after a hidden one stays when its own file exists.
		expect(grep(".env:1: K\nsrc/a.ts:1: ok")).toBe("src/a.ts:1: ok");
		expect(find(".env\nsrc/a.ts")).toBe("src/a.ts");
	});

	test("the rest of a hidden name stays hidden when a visible file has that name too", () => {
		const made = [path.join(proj, "c"), path.join(proj, "dk", "a:3: b\nc")];
		for (const p of made) {
			fs.mkdirSync(path.dirname(p), { recursive: true });
			fs.writeFileSync(p, "placeholder\n");
		}
		try {
			expect(grep("dk/a:3: b\nc:1: TOKEN=s1")).toBe(NO_GREP);
			expect(find("dk/a:3: b\nc")).toBe(NO_FIND);
			// Control: with no such hidden name, the visible file's line stays.
			fs.rmSync(made[1]);
			expect(grep(".env:1: K\nc:1: ok")).toBe("c:1: ok");
		} finally {
			for (const p of made) fs.rmSync(p, { force: true });
		}
	});

	test("G4: a backslash name in a credential path, root and entry spelled through different links", () => {
		const real = fs.realpathSync(proj);
		const a = path.join(real, "cre\\ds.ini");
		const b = path.join(proj, "cr2\\ds.ini");
		for (const p of [a, b]) fs.writeFileSync(p, "placeholder\n");
		try {
			const e2 = { ...env, credentialEnv: { AWS_SHARED_CREDENTIALS_FILE: a, AWS_CONFIG_FILE: b } };
			const l2: HiddenLists = { fixed: fixedHidden(e2), configured: configuredHidden(e2, e2.credentialEnv) };
			for (const root of [proj, real]) {
				expect(filterReaderOutput("grep", "src/a.ts:1: ok\ncre/ds.ini:1: K=x\ncr2/ds.ini:1: K=y", root, l2, e2).text).toBe("src/a.ts:1: ok");
			}
		} finally {
			for (const p of [a, b]) fs.rmSync(p, { force: true });
		}
	});
});
