/**
 * T24 P3.2 Task 9 (SPEC-boundary I.job, open item "tart run"; owner-run): can `tart run` be a door job? Its VM process
 * may not be a child of tart (Virtualization.framework starts it), so the door job's marker scan may not find it.
 * Starts `tart run <vm> --no-graphics` under the door-job profile (doorJobProfile, its own marker and control, the
 * never-written list of this home), waits up to 120 s for `tart ip <vm>`, scans the job's marker, finds the VM's
 * Virtualization process (one that was not there before the start), stops the job with `guard-door --stop`, waits up to
 * 30 s for the VM to be stopped and gone. Prints PASS or FAIL: <why> (bench/tart-probe-verdict.ts). Always ends with
 * `tart stop <vm>` and removes its temp folder. Refuses to start when the VM already runs. On PASS, TART_RUN_JOB in
 * src/door/job.ts may turn on (a one-line commit with this output).
 *   bun bench/tart-job-probe.ts [vm]        (default vm: mac_jr)
 */
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { jobRunOf, scanJobs, stopJobs } from "../src/box/jobs.ts";
import { neverWrittenPaths } from "../src/box/policy.ts";
import { buildDoor, execRunner, findCompiler } from "../src/door/build.ts";
import { doorJobFiles, doorJobProfile } from "../src/door/job.ts";
import { doorJobDir, doorPlaces } from "../src/door/places.ts";
import type { Env } from "../src/effects.ts";
import { type TartProbeFacts, tartProbeVerdict } from "./tart-probe-verdict.ts";

const vm = process.argv[2] ?? "mac_jr";
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const say = (s: string) => console.log(`tart-probe: ${s}`);

if (process.platform !== "darwin") {
	say("skipped (needs macOS)");
	process.exit(0);
}
if (!(await findCompiler(execRunner))) {
	say("FAIL: no C compiler to build guard-door (xcode-select --install)");
	process.exit(1);
}
const which = spawnSync("/usr/bin/which", ["tart"], { encoding: "utf8" });
if (which.status !== 0) {
	say("FAIL: tart is not on PATH");
	process.exit(1);
}
const tart = fs.realpathSync(which.stdout.trim());
const tartRun = (args: string[], timeout = 30_000) => spawnSync(tart, args, { encoding: "utf8", timeout });
const vmState = (): string | undefined => {
	const r = tartRun(["list", "--format", "json"]);
	try {
		return (JSON.parse(r.stdout) as { Name: string; State: string }[]).find((v) => v.Name === vm)?.State;
	} catch {
		return undefined;
	}
};
// -ww: without it ps cuts the command at its width, and the VM's path (.../XPCServices/com.apple.Virtualization.VirtualMachine.xpc/...) is longer.
const vmProcLines = (): { pid: number; ppid: number; command: string }[] =>
	spawnSync("/bin/ps", ["-axww", "-o", "pid=,ppid=,command="], { encoding: "utf8" })
		.stdout.split("\n")
		.filter((l) => /com\.apple\.Virtualization|Virtualization\.framework/.test(l))
		.map((l) => {
			const [pid, ppid, ...rest] = l.trim().split(/\s+/);
			return { pid: Number(pid), ppid: Number(ppid), command: rest.join(" ") };
		})
		.filter((p) => Number.isInteger(p.pid) && p.pid > 0);
const vmProcs = (): number[] => vmProcLines().map((p) => p.pid);
/** Every process, for the report of what appeared while the VM started (the VM's process name is not known here). */
const allProcs = (): Map<number, string> =>
	new Map(
		spawnSync("/bin/ps", ["-axww", "-o", "pid=,ppid=,user=,command="], { encoding: "utf8", maxBuffer: 64 << 20 })
			.stdout.split("\n")
			.filter((l) => l.trim())
			.map((l) => [Number(l.trim().split(/\s+/)[0]), l.trim()] as [number, string]),
	);
const alive = (pid: number) => {
	try {
		process.kill(pid, 0);
		return true;
	} catch (e) {
		return (e as NodeJS.ErrnoException).code === "EPERM";
	}
};

const state = vmState();
if (state === undefined) {
	say(`FAIL: no VM named ${vm} in tart list`);
	process.exit(1);
}
if (state !== "stopped") {
	say(`FAIL: ${vm} is ${state}; stop it first (tart stop ${vm}); nothing started`);
	process.exit(1);
}

const top = fs.realpathSync(fs.mkdtempSync("/private/tmp/pg-tart-"));
let child: ReturnType<typeof spawn> | undefined;
let code = 1;
try {
	const places = doorPlaces({ home: top }, "tart-probe");
	const built = await buildDoor(places);
	if (!built.ok) throw new Error(`guard-door did not build: ${built.why}`);
	const markerRoot = path.dirname(places.markers);
	const f = doorJobFiles(doorJobDir(places, 1));
	fs.mkdirSync(f.dir, { recursive: true, mode: 0o700 });
	fs.writeFileSync(f.marker, "", { mode: 0o400 });
	fs.writeFileSync(f.control, "", { mode: 0o600 });
	const home = os.homedir();
	fs.writeFileSync(f.profile, doorJobProfile(markerRoot, f.marker, "d1", neverWrittenPaths({ root: home, home, cdpath: false } as Env)));
	const log = path.join(top, "tart.log");
	const out = fs.openSync(log, "a");
	const before = new Set(vmProcs());
	const beforeAll = allProcs();
	say(`starting ${tart} run ${vm} --no-graphics under the door-job profile (log ${log})`);
	let exited: string | undefined;
	child = spawn("/usr/bin/sandbox-exec", ["-f", f.profile, tart, "run", vm, "--no-graphics"], { detached: true, stdio: ["ignore", out, out] });
	child.on("exit", (c, s) => {
		const last = fs.readFileSync(log, "utf8").trim().split("\n").pop() ?? "";
		exited = `${s ? `signal ${s}` : `exit ${c}`}${last ? `: ${last.slice(0, 200)}` : ""}`;
	});
	let ipSeen = false;
	for (const end = Date.now() + 120_000; Date.now() < end && exited === undefined; ) {
		const ip = tartRun(["ip", vm, "--wait", "5"], 15_000);
		if (ip.status === 0 && ip.stdout.trim()) {
			ipSeen = true;
			say(`${vm} answers at ${ip.stdout.trim()}`);
			break;
		}
		await sleep(1000);
	}
	const facts: TartProbeFacts = { ipSeen, ...(child.pid ? { tartPid: child.pid } : {}), startedPids: [], vmPids: [], flaggedPids: [], leftAfterStop: [], vmStopped: false, vmGone: false };
	if (exited !== undefined) facts.exitedEarly = exited;
	else {
		const fresh = vmProcLines().filter((p) => !before.has(p.pid));
		facts.vmPids = fresh.map((p) => p.pid);
		for (const p of fresh) say(`new VM process ${p.pid} (parent ${p.ppid}): ${p.command.slice(0, 160)}`);
		const now = allProcs();
		const appeared = [...now].filter(([pid]) => !beforeAll.has(pid)).map(([, line]) => line);
		// sandbox-exec execs tart, so the spawned pid is tart's; its descendants by ppid, among the new processes.
		const ppid = (line: string) => Number(line.split(/\s+/)[1]);
		const desc = new Set<number>(child.pid ? [child.pid] : []);
		for (let grew = true; grew; ) {
			grew = false;
			for (const [pid, line] of now) if (!beforeAll.has(pid) && !desc.has(pid) && desc.has(ppid(line))) (desc.add(pid), (grew = true));
		}
		facts.startedPids = [...desc].filter((p) => p !== child?.pid);
		say(`processes that appeared since the start (pid ppid user command), ${appeared.length}:`);
		for (const line of appeared) console.log(`  ${line.slice(0, 220)}`);
		const run = jobRunOf(built.path);
		const flagged = (await scanJobs(run, f.control, [f.marker])).get(f.marker) ?? [];
		facts.flaggedPids = flagged.map((p) => p.pid);
		say(`scan flagged: ${flagged.map((p) => `${p.pid} ${p.comm}`).join(", ") || "none"}; new VM processes: ${facts.vmPids.join(", ") || "none"}`);
		facts.leftAfterStop = (await stopJobs(run, f.control, [f.marker], 5000)).map((p) => p.pid);
		for (const end = Date.now() + 30_000; Date.now() < end; await sleep(1000)) {
			facts.vmStopped = vmState() === "stopped";
			facts.vmGone = facts.vmPids.every((p) => !alive(p));
			if (facts.vmStopped && facts.vmGone) break;
		}
	}
	const v = tartProbeVerdict(facts);
	say(`${v.pass ? "PASS" : "FAIL"}: ${v.why}`);
	console.log(JSON.stringify(facts));
	code = v.pass ? 0 : 1;
} catch (e) {
	say(`FAIL: ${e instanceof Error ? e.message : String(e)}`);
} finally {
	tartRun(["stop", vm], 60_000);
	if (child?.pid && child.exitCode === null) {
		try {
			process.kill(-child.pid, "SIGKILL");
		} catch {}
	}
	say(`after cleanup ${vm} is ${vmState() ?? "unknown"}`);
	fs.rmSync(top, { recursive: true, force: true });
}
process.exit(code);
