import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";
import { analyse, prepare } from "../src/decide.ts";
import { envelopeOf } from "../src/gate.ts";
import { tagsOf } from "../src/effects.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { planOffers } from "../src/offers.ts";
import { parseCommand, type SimpleCommand } from "../src/parse.ts";
import { matches, parseRule, type Rule, type Subject } from "../src/rules.ts";
import { type FsLike, RuleStore } from "../src/store.ts";

const env = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
const ROOT = env.root;
const INCIDENT = "ssh -T build-mac /bin/bash <<'SH'\ncd ~/src/app\nswift build && swift test\nSH";

const parse = (cmd: string) => parseCommand(cmd, ROOT, env);
const subj = (cmd: string): Subject => ({ tool: "bash", cmd: parse(cmd).commands[0] });
const tags = (cmd: string) => tagsOf(parse(cmd).commands.at(-1) as SimpleCommand, env);
function plan(cmd: string, rules: Rule[] = []) {
	const { subjects, parsed } = prepare({ tool: "bash", input: { command: cmd } }, { env, cwd: ROOT });
	return planOffers(subjects, parsed, rules, env, true);
}
const envelope = (cmd: string) => envelopeOf(prepare({ tool: "bash", input: { command: cmd } }, { env, cwd: ROOT }), env);

describe("remote-exec detection", () => {
	test("incident: heredoc into ssh with a command", () => {
		expect(parse(INCIDENT).ok).toBe(true);
		expect(tags(INCIDENT).has("remote-exec")).toBe(true);
	});
	test("command after the host, stdin feeds, code-running options", () => {
		for (const cmd of [
			"ssh host 'rm -rf ~'",
			"ssh -i key -p 22 host uptime",
			"ssh -p22 host ls",
			"ssh host < script.sh",
			"cat script.sh | ssh host",
			"ssh host <<< 'ls'",
			"ssh -o ProxyCommand='sh -c x' host",
			"ssh -oRemoteCommand=ls host",
			"ssh -F ./cfg host",
			"mosh host -- top",
			"docker exec c sh -c 'ls'",
			"docker --context x exec c ls",
			"docker compose exec web ls",
			"docker run --rm alpine ls",
			"podman exec c ls",
			"kubectl exec pod -- ls",
			"kubectl -n ns exec pod -- ls",
			"gcloud compute ssh vm --command=ls",
			"aws ssm send-command --document-name AWS-RunShellScript",
			"vagrant ssh -c ls",
			"rsync -e 'sh -c x' a host:b",
			"scp -S ./evil a host:b",
		])
			expect([cmd, tags(cmd).has("remote-exec")]).toEqual([cmd, true]);
	});
	test("plain interactive ssh and port forwards stay network ops", () => {
		for (const cmd of ["ssh host", "ssh -i key -p 22 user@host", "ssh -N -L 8080:localhost:80 host", "docker ps", "kubectl get pods"]) {
			expect([cmd, tags(cmd).has("remote-exec")]).toEqual([cmd, false]);
		}
		expect(tags("ssh host").has("net")).toBe(true);
		expect(plan("ssh host").options.length).toBeGreaterThan(0);
	});
});

describe("SSH expansion and opaque remote execution", () => {
	test("the incident offers rules for the two remote build commands", () => {
		const p = plan(INCIDENT);
		expect(p.options.find((o) => o.where === "session" && o.what === "exact")?.rules.map((r) => [r.host, r.program, r.argv])).toEqual([
			["build-mac", "swift", ["build"]], ["build-mac", "swift", ["test"]],
		]);
		expect(envelope(INCIDENT)).toBe("runs on build-mac");
	});
	test("the gate judges the transport when the heredoc cannot reach remote stdin", () => {
		for (const call of ["ssh -n alpha sh -s <<'SH'", "ssh alpha -Tn sh -s <<'SH'", "ssh alpha sh -s 3<<'SH'", "ssh alpha sh -s <<'SH' 0>&1", "ssh alpha sh -s <<'SH' </dev/null"]) {
			expect(envelope(call + "\nprintf sample\nSH")).toContain("remote-exec");
		}
		expect(envelope("ssh alpha sh -s 0<<'SH' 2>&1\nprintf sample\nSH")).toBe("runs on alpha");
		expect(envelope("ssh alpha sh -s 0>&1 <<'SH'\nprintf sample\nSH")).toBe("runs on alpha");
		expect(envelope("{ ssh alpha sh -s <<'SH'\nprintf sample\nSH\n} 0>&1")).toBe("runs on alpha");
		expect(envelope("ssh -n alpha pwd")).toBe("runs on alpha");
	});
	test("ssh host 'rm -rf ~' is outside the envelope because it runs on the host", () => {
		expect(envelope("ssh host 'rm -rf ~'")).toBe("runs on host");
		expect(envelope("ssh -p 2222 host ls")).toContain("remote-exec");
		expect(envelope("docker exec c sh -c ls")).toContain("remote-exec");
		expect(envelope("kubectl exec pod -- ls")).toContain("remote-exec");
	});
	test("store.save refuses a persistent rule for a remote command", () => {
		const s = subj(INCIDENT);
		const rule: Rule = { effect: "allow", tool: "bash", program: "ssh", argv: [], extraArgs: true, net: true };
		const store = new RuleStore({ env, globalDir: "/g", projectFile: `${ROOT}/.pi/pi-guard.json`, trusted: () => true, fs: { readFile: () => undefined, writeFile: () => {} } });
		const r = store.save("global", rule, rule, s, INCIDENT);
		expect(r.ok).toBe(false);
		expect(r.reason).toContain("another machine");
	});
	test("no allow rule ever covers a remote command, even an exact one", () => {
		const exact = parseRule("ssh -T build-mac /bin/bash", env).rule as Rule;
		expect(matches(exact, subj(INCIDENT), env)).toBe(false);
	});
});

describe("saved remote-exec rules are narrowed on load with a warning", () => {
	const incidentRule = { rule: { effect: "allow", tool: "bash", program: "ssh", argv: [], extraArgs: true, net: true }, scope: "global", approved: INCIDENT, hits: 1 };
	function load(rules: unknown[]) {
		const files: Record<string, string> = { "/g/rules.json": JSON.stringify({ version: 1, rules }) };
		const fs: FsLike = { readFile: (p) => files[p], writeFile: (p, d) => void (files[p] = d) };
		const store = new RuleStore({ env, globalDir: "/g", projectFile: `${ROOT}/.pi/pi-guard.json`, trusted: () => true, fs });
		store.load();
		return { store, files };
	}
	test("incident rule: kept (file intact), warned, never covers remote commands, still covers plain ssh", () => {
		const { store, files } = load([incidentRule]);
		expect(store.global.length).toBe(1);
		expect(store.warnings.some((w) => w.includes("narrowed") && w.includes("another machine"))).toBe(true);
		const r = store.global[0].rule;
		expect(matches(r, subj(INCIDENT), env)).toBe(false);
		expect(matches(r, subj("ssh host 'rm -rf ~'"), env)).toBe(false);
		expect(matches(r, subj("ssh host"), env)).toBe(true);
		expect(JSON.parse(files["/g/rules.json"]).rules.length).toBe(1);
	});
	test("docker <any args> and docker exec rules are narrowed too", () => {
		const { store } = load(["docker *", "docker exec *", "kubectl exec *", "docker build *"]);
		expect(store.warnings.filter((w) => w.includes("container")).length).toBe(3);
		const docker = store.global[0].rule;
		expect(matches(docker, subj("docker exec c rm -rf /"), env)).toBe(false);
		expect(matches(docker, subj("docker ps"), env)).toBe(true);
	});
	test("analyse: a saved ssh * rule no longer auto-allows the incident", () => {
		const { store } = load([incidentRule]);
		const a = analyse({ tool: "bash", input: { command: INCIDENT } }, { env, cwd: ROOT, rules: store.all().map((r) => r.rule), monitor: new TraceMonitor(env) });
		expect(a.final?.decision).not.toBe("allow");
	});
});

describe("scp/rsync to another machine: Allow once only", () => {
	test("remote copy offers nothing persistent; local rsync still can", () => {
		for (const cmd of ["scp a.txt host:/tmp/", "scp user@host:x ./y", "rsync -a dist/ host:/srv/app"]) {
			const p = plan(cmd);
			expect([cmd, p.options]).toEqual([cmd, []]);
			expect(p.reason).toContain("copies files to or from another machine");
		}
		expect(plan("rsync -a src/ build/").options.length).toBeGreaterThan(0);
	});
	test("scp's local destination is a write target (protected paths stay protected)", () => {
		expect(tags("scp host:x ~/.bashrc").has("write-outside")).toBe(true);
		const a = analyse({ tool: "bash", input: { command: "scp host:x ~/.pi/agent/pi-guard/rules.json" } }, { env, cwd: ROOT, rules: [], monitor: new TraceMonitor(env) });
		expect(a.final?.decision).toBe("deny");
	});
	test("bare host:path is not treated as a project path", () => {
		expect(tags("scp a.txt build-mac:/etc/x").has("net")).toBe(true);
		const rule = parseRule("scp *", env, { pathGlob: `${ROOT}/**` }).rule as Rule;
		expect(matches(rule, subj("scp a.txt build-mac:/etc/x"), env)).toBe(false);
	});
});

describe("T24 (D5): the ssh door's decide never opts into jobs", () => {
	test("builtin.ts calls analyse with no jobs key, and a remote lifetime form is unsupervised even with jobs on", () => {
		const src = fs.readFileSync(path.join(import.meta.dir, "../src/door/builtin.ts"), "utf8");
		const call = src.match(/const a = analyse\([^\n]*\);/)?.[0] ?? "";
		expect(call).toContain("analyse(");
		expect(call).not.toContain("jobs");
		const a = analyse({ tool: "bash", input: { command: "ssh h 'sleep 9 &'" } }, { env, cwd: env.root, rules: [], monitor: new TraceMonitor(env), jobs: true });
		expect([a.final?.decision, a.final?.stage, a.final?.job]).toEqual(["deny", "unsupervised", undefined]);
	});
});
