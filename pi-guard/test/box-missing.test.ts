import { afterAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { protectedPresent, restoreMissing } from "../src/box/missing.ts";
import { CheckpointStore } from "../src/checkpoint/store.ts";

const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "box-missing-")));
afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
const home = path.join(top, "home");
const base = path.join(home, ".pi/agent/pi-guard/checkpoints");
const write = (file: string, text = "x") => {
	fs.mkdirSync(path.dirname(file), { recursive: true });
	fs.writeFileSync(file, text);
};
let n = 0;

/** A repo with protected and plain files and a checkpoint of it, as a run's baseline. */
async function fixture() {
	const root = path.join(home, `r${n++}`);
	write(path.join(root, "package.json"), "{}");
	write(path.join(root, "d/CMakeLists.txt"), "project(x)");
	write(path.join(root, "d/.npmrc"), "ignore-scripts=true");
	write(path.join(root, "d/a.c"), "int a;");
	execFileSync("git", ["init", "-q", "."], { cwd: root });
	const store = new CheckpointStore(base, { home });
	const snap = await store.snapshot([root], "before");
	if (!snap.ok) throw new Error(snap.why);
	const id = snap.checkpoints[0]?.id ?? (await store.list(root))[0].id;
	return { root, store, id, at: (rel: string) => path.join(root, rel), away: path.join(top, `away-${n}`) };
}

describe("protectedPresent", () => {
	test("lists the protected files the checkpoint holds, and only those", async () => {
		const f = await fixture();
		expect((await protectedPresent(f.store, f.root, f.id)).sort()).toEqual(["d/.npmrc", "d/CMakeLists.txt", "package.json"]);
	});
});

describe("restoreMissing (review 9: a folder moved into the temp dir takes its protected files out of the root)", () => {
	test("protected files gone with their folder are put back; present ones are left alone", async () => {
		const f = await fixture();
		const rels = await protectedPresent(f.store, f.root, f.id);
		fs.renameSync(f.at("d"), f.away);
		const r = await restoreMissing(f.store, f.root, f.id, rels);
		expect(r.restored.sort()).toEqual(["d/.npmrc", "d/CMakeLists.txt"]);
		expect(r.failed).toEqual([]);
		expect(fs.readFileSync(f.at("d/.npmrc"), "utf8")).toBe("ignore-scripts=true");
		expect(fs.readFileSync(f.at("package.json"), "utf8")).toBe("{}");
	});
	test("a folder the run locked in its place is unlocked first", async () => {
		const f = await fixture();
		const rels = await protectedPresent(f.store, f.root, f.id);
		fs.renameSync(f.at("d"), f.away);
		fs.mkdirSync(f.at("d"));
		fs.chmodSync(f.at("d"), 0o000);
		const r = await restoreMissing(f.store, f.root, f.id, rels);
		expect(r.restored.sort()).toEqual(["d/.npmrc", "d/CMakeLists.txt"]);
		expect(fs.readFileSync(f.at("d/CMakeLists.txt"), "utf8")).toBe("project(x)");
	});
	test("a link where the folder was is not written through; the file is reported, not restored elsewhere", async () => {
		const f = await fixture();
		const rels = await protectedPresent(f.store, f.root, f.id);
		fs.renameSync(f.at("d"), f.away);
		const elsewhere = path.join(top, `elsewhere-${n}`);
		fs.mkdirSync(elsewhere);
		fs.symlinkSync(elsewhere, f.at("d"));
		const r = await restoreMissing(f.store, f.root, f.id, rels);
		expect(r.restored).toEqual([]);
		expect(r.failed.map((x) => x.rel).sort()).toEqual(["d/.npmrc", "d/CMakeLists.txt"]);
		expect(fs.readdirSync(elsewhere)).toEqual([]);
	});
});
