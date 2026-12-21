/**
 * Review C1 D: a boxed call's denial watch (`log stream`) ends when pi does, however pi dies: its cap timer dies with pi,
 * so the watch holds pi's end of a pipe and its group is killed when the pipe closes. Nothing else is ever signalled.
 */
import { describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import path from "node:path";
import { spawnTied, watchSandboxLog } from "../src/box/seatbelt.ts";

const alive = (pid: number) => {
	try {
		process.kill(pid, 0);
		return true;
	} catch {
		return false;
	}
};
const childrenOf = (ppid: number) =>
	execFileSync("/bin/ps", ["-axo", "pid=,ppid="], { encoding: "utf8" })
		.split("\n")
		.map((l) => l.trim().split(/\s+/).map(Number))
		.filter(([, p]) => p === ppid)
		.map(([pid]) => pid);
const gone = async (pids: number[], ms = 3_000) => {
	for (let t = 0; t < ms && pids.some(alive); t += 50) await Bun.sleep(50);
	return pids.filter(alive);
};

describe.if(process.platform === "darwin")("review C1 D: the denial watch ends with pi", () => {
	test("spawnTied: the program runs as the child itself; ending pi's end of the pipe ends it and its watcher", async () => {
		const c = spawnTied(["/bin/sleep", "600"]);
		const pid = c.pid as number;
		await Bun.sleep(200);
		expect(alive(pid)).toBe(true);
		expect(execFileSync("/bin/ps", ["-o", "comm=", "-p", String(pid)], { encoding: "utf8" }).trim()).toBe("/bin/sleep");
		const group = execFileSync("/bin/ps", ["-axo", "pid=,pgid="], { encoding: "utf8" }).split("\n").map((l) => l.trim().split(/\s+/).map(Number)).filter(([, g]) => g === pid).map(([p]) => p);
		expect(group.length).toBe(2);
		c.stdin?.end();
		expect(await gone(group)).toEqual([]);
	});

	test("pi killed with SIGKILL mid-call: its log stream watch is gone within seconds", async () => {
		const parent = Bun.spawn(["bun", path.join(import.meta.dir, "fixtures", "watch-parent.ts"), path.join(import.meta.dir, "..", "src", "box", "seatbelt.ts")], { stdout: "pipe", stderr: "ignore" });
		const reader = parent.stdout.getReader();
		const first = new TextDecoder().decode((await reader.read()).value);
		expect(first).toContain("ready");
		const kids = childrenOf(parent.pid);
		expect(kids.length).toBeGreaterThan(0);
		expect(kids.every(alive)).toBe(true);
		const tree = [...kids, ...kids.flatMap(childrenOf)];
		process.kill(parent.pid, "SIGKILL");
		await parent.exited;
		expect(await gone(tree)).toEqual([]);
	}, 20_000);

	test("stop() ends the watch's whole group", async () => {
		const w = await watchSandboxLog(5_000);
		expect(w).toBeDefined();
		const rows = execFileSync("/bin/ps", ["-axo", "pid=,ppid=,pgid=,command="], { encoding: "utf8" }).split("\n").map((l) => /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(.*)$/.exec(l)).filter((m) => m !== null);
		const kids = rows.filter((m) => Number(m[2]) === process.pid && m[4].startsWith("/usr/bin/log stream")).map((m) => Number(m[1]));
		const tree = rows.filter((m) => kids.includes(Number(m[3]))).map((m) => Number(m[1]));
		expect(tree.length).toBeGreaterThan(0);
		w?.stop();
		expect(await gone(tree)).toEqual([]);
	}, 20_000);
});
