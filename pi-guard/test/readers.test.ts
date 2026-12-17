import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { configuredHidden, fixedHidden } from "../src/box/policy.ts";
import { filterReaderOutput, grepHits, type HiddenLists, readerRefusal, readerRoot } from "../src/readers.ts";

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
			text: "proj/src/a.ts\n[pi-guard left out 2 paths from hidden files]\n",
			dropped: 2,
		});
	});

	test("grep drops match and context lines from hidden files", () => {
		expect(filterReaderOutput("grep", ".env:1: K=v\n.env-2- X=y\nsrc/a.ts:3: K\n", proj, lists, env)).toEqual({
			text: "src/a.ts:3: K\n[pi-guard left out 2 lines from hidden files]\n",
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
