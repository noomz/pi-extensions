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

