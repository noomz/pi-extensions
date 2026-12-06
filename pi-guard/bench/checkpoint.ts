/**
 * Time a checkpoint of a real project: cold (new store), then warm with no change. The store goes
 * to a temp base and the project is only read.
 *   bun bench/checkpoint.ts <project-dir>
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { CheckpointStore } from "../src/checkpoint/store.ts";

const root = process.argv[2];
if (!root) throw new Error("usage: bun bench/checkpoint.ts <project-dir>");
const base = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-ckpt-bench-"));
// A huge budget, so the numbers are the real costs rather than "too-slow".
const store = new CheckpointStore(base, { budgetMs: 600_000, maxFiles: 1_000_000 });
const show = (name: string, r: Awaited<ReturnType<CheckpointStore["snapshot"]>>) =>
	console.log(name.padEnd(28), r.ok ? `${r.ms} ms, ${r.checkpoints.length} checkpoint(s), ${r.checkpoints[0]?.files ?? 0} changed files` : `FAILED ${r.why} ${r.detail ?? ""}`);

show("cold (new store)", await store.snapshot([root], "bench cold"));
show("warm, nothing changed", await store.snapshot([root], "bench warm"));
console.log("store size:", Bun.spawnSync(["du", "-sh", base]).stdout.toString().split("\t")[0]);
fs.rmSync(base, { recursive: true, force: true });
