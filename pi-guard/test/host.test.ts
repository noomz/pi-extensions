import { describe, expect, test } from "bun:test";
import { analyse } from "../src/decide.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { parseCommand } from "../src/parse.ts";
import { remoteScript } from "../src/remote.ts";
import { checkS3 } from "../src/harddeny.ts";
import { contains, conflicts, overlaps, parseRule, type Rule } from "../src/rules.ts";
import { coversText, defaultWhat, planOffers } from "../src/offers.ts";
import { ruleText } from "../src/ui.ts";

const env = { root: "/home/dev/proj", home: "/home/dev", cdpath: false };
const trust = (host = "build-mac"): Rule => parseRule(`trust ${host}`, env).rule as Rule;
const rule = (o: Record<string, unknown>): Rule => parseRule(o, env).rule as Rule;

function decide(command: string, rules: Rule[] = [trust()], monitor = new TraceMonitor(env)) {
	const a = analyse({ tool: "bash", input: { command } }, { env, cwd: env.root, rules, monitor });
	return a.final ?? a.pending;
}
const verdict = (command: string, rules?: Rule[]) => {
	const d = decide(command, rules);
	return `${d?.decision} ${d?.stage}`;
};

describe("trusted host: read-only commands pass", () => {
	test.each([
		"ssh build-mac tail -n 50 /tmp/x.log",
		"ssh build-mac 'tail /tmp/a; ls /System/Library/ColorSync/Profiles'",
		"ssh -T build-mac 'cd /tmp/build && ls -la && git status'",
		"ssh -o ConnectTimeout=5 build-mac uptime | head -1".replace("uptime", "uname -a"),
		"ssh build-mac bash -s <<'EOF'\ncd ~/src/app\ngit log --oneline -n 5\ncat Package.swift\nEOF",
		"cd sub && ssh build-mac ls",
		"ssh -T build-mac /bin/bash <<'SH'\ncd /tmp/b\ntail -8 after.log\nSH",
		"ssh -T build-mac 'tail -3 /tmp/x.log' 2>&1",
		"ssh build-mac ls 2>/dev/null",
		`ssh -T build-mac 'tail -12 /tmp/b/after.log; grep -E "Build complete|Executed 35 tests|failed" /tmp/b/build.log'`,
	])("%s", (cmd) => {
		const d = decide(cmd);
		expect(`${d?.decision} ${d?.stage}`).toBe("allow host-trust");
		expect(d?.reason).toContain("build-mac");
	});
});

describe("trusted host: never auto-allowed", () => {
	test.each([
		["write on the trusted host", "ssh build-mac 'ls; rm -rf /tmp/x'"],
		["remote secret", "ssh build-mac cat ~/.ssh/id_ed25519"],
		["remote redirect", "ssh build-mac 'ls > /tmp/out'"],
		["local output redirect", "ssh build-mac ls > /tmp/out"],
		["local input redirect", "ssh build-mac cat < notes.txt"],
		["stdin pipe", "tar c . | ssh build-mac tar x"],
		["wrapper", "sudo ssh build-mac ls"],
		["other user", "ssh -l root build-mac ls"],
		["user@ is a different identity", "ssh root@build-mac ls"],
		["port", "ssh -p 2222 build-mac ls"],
		["jump host", "ssh -J bastion build-mac ls"],
		["config file", "ssh -F ./cfg build-mac ls"],
		["code option before host", "ssh -o ProxyCommand=nc build-mac ls"],
		["code option after host", "ssh build-mac -o ProxyCommand=nc ls"],
		["agent forwarding", "ssh -A build-mac ls"],
		["nested ssh", "ssh build-mac 'ssh other ls'"],
		["dynamic arg", "ssh build-mac ls $DIR"],
		["fish quoting", "ssh build-mac \"echo 'a\\\\' '; rm -rf ~ #'\""],
		["remote expansion", "ssh build-mac 'cat $HOME/x'"],
		["expansion in double quotes", `ssh build-mac 'grep "$(id)" /tmp/x'`],
		["backslash in single quotes", `ssh build-mac "grep 'a\\\\' /tmp/x"`],
		["unterminated quote", `ssh build-mac "grep 'a /tmp/x"`],
		["bare heredoc goes to the login shell", "ssh build-mac <<'EOF'\nls\nEOF"],
		["unquoted heredoc", "ssh build-mac bash -s <<EOF\nls\nEOF"],
		["fish -s heredoc", "ssh build-mac fish -s <<'EOF'\nls\nEOF"],
		["zsh = expansion", "ssh build-mac cat =ls"],
		["network on the host", "ssh build-mac curl https://x.dev"],
		["untrusted host", "ssh other ls"],
		["cd alone on an untrusted host", "ssh other cd /tmp"],
		["remote dot-dir", "ssh build-mac cat /tmp/x/.config/gh/hosts.yml"],
		["remote history", "ssh build-mac tail ~/.zsh_history"],
		["remote process environment (found by props)", "ssh build-mac cat /proc/self/environ"],
		["remote ~/Library", "ssh build-mac ls ~/Library/Mail"],
		["remote recursive grep (found by props)", "ssh build-mac grep -ro token /tmp"],
		["remote absolute ~/Library", "ssh build-mac ls /Users/dev/Library/Messages"],
		["remote relative cd into ~/Library", "ssh build-mac 'cd Library && cat Mail/x'"],
		["remote relative cd, then a bare ls", "ssh build-mac 'cd Library/Mail && ls'"],
		["local append to a file", "ssh build-mac ls >> out.txt"],
		["heredoc shell with a script arg", "ssh build-mac bash x.sh <<'EOF'\nls\nEOF"],
		["bash -c heredoc body", "ssh build-mac bash -s <<'EOF'\nbash -c 'rm -rf /tmp/x'\nEOF"],
	])("%s", (_why, cmd) => {
		expect(decide(cmd)?.decision).not.toBe("allow");
	});

	test("a HOME shifted earlier in the call still asks on a trusted host, and ~ is not expanded with the old home", () => {
		const mbp = [trust("mbp")];
		for (const cmd of ["export HOME=~/.kube; ssh mbp cat ~/config", "export HOME=~/.kube; ssh mbp grep token ~/config", "HOME=/x; ssh mbp cat ~/config"]) {
			expect([cmd, decide(cmd, mbp)?.decision]).toEqual([cmd, "ask"]);
			expect([cmd, remoteScript(parseCommand(cmd, env.root, env).commands.at(-1)!)]).toEqual([cmd, undefined]);
		}
		// Ordinary trusted reads keep their verdict.
		for (const cmd of ["ssh mbp cat ~/config", "ssh mbp grep token ~/config"]) expect([cmd, verdict(cmd, mbp)]).toEqual([cmd, "allow host-trust"]);
	});
	test("untrusted host, path inside the local project: no local read-only shortcut", () => {
		expect(verdict(`ssh other 'cd ${env.root} && ls'`, [])).not.toStartWith("allow");
		expect(verdict(`ssh other 'cd ${env.root} && ls'`)).not.toStartWith("allow");
	});

	test("catastrophic remote command is hard-denied with the host named", () => {
		const d = decide("ssh build-mac 'rm -rf ~'");
		expect(d?.stage).toBe("hard-deny");
		expect(d?.reason).toStartWith("on build-mac:");
	});

	test("a local deny rule without a host applies on every host", () => {
		const d = decide("ssh build-mac git log", [trust(), rule({ effect: "deny", program: "git", argv: ["log"], extraArgs: true })]);
		expect(d?.stage).toBe("deny-rule");
	});

	test("a secret read earlier in the session still blocks ssh to a trusted host", () => {
		const mon = new TraceMonitor(env);
		mon.observe({ tool: "read", path: `${env.root}/.env` });
		expect(decide("ssh build-mac ls", [trust()], mon)?.stage).toBe("monitor");
	});

	test("a host rule without readonly is not trust: only its program", () => {
		const swift = rule({ program: "swift", argv: ["build"], extraArgs: true, host: "build-mac" });
		expect(verdict("ssh build-mac 'cd /tmp/app && swift build -c release'", [swift])).toBe("allow rule");
		expect(verdict("ssh build-mac 'rm -rf /tmp/app'", [swift])).not.toStartWith("allow");
		expect(verdict("ssh other swift build", [swift])).not.toStartWith("allow");
		// The same rule without a host never covers a remote command.
		expect(verdict("ssh build-mac swift build", [rule({ program: "swift", argv: ["build"], extraArgs: true })])).not.toStartWith("allow");
	});

	test("remote commands stay outside the Jev envelope", () => {
		expect(decide("ssh build-mac swift build", [trust()])?.envelope).toBe(false);
	});
});

describe("near misses name only rules that could cover the command", () => {
	const HOST = "tester@192.0.2.20";
	const near = (command: string, rules: Rule[]) => analyse({ tool: "bash", input: { command } }, { env, cwd: env.root, rules, monitor: new TraceMonitor(env) }).pending?.nearMisses;
	const lsLocal = parseRule("ls *", env).rule as Rule;

	test("a local rule is not a near miss for commands on a host", () => {
		const cmd = `ssh -o BatchMode=yes ${HOST} "ls -a /tmp/x; ls /Library/x; swift test --help | grep -A2 build-system"`;
		expect(near(cmd, [lsLocal])).toEqual([]);
	});

	test("a rule on the same host is a near miss, listed once", () => {
		const swift = rule({ program: "swift", argv: ["build"], extraArgs: true, host: HOST });
		const swiftElsewhere = rule({ program: "swift", argv: ["build"], extraArgs: true, host: "build-mac" });
		const cmd = `ssh ${HOST} "swift test --help; swift test --list-tests"`;
		expect(near(cmd, [lsLocal, swiftElsewhere, swift])).toEqual([swift]);
	});

	test("a local rule is still a near miss for local commands, listed once", () => {
		const lint = parseRule("pnpm lint *", env).rule as Rule;
		const onHost = rule({ program: "pnpm", argv: ["lint"], extraArgs: true, host: HOST });
		expect(near("pnpm test && pnpm test --update", [lint, onHost])).toEqual([lint]);
	});
});

describe("read-only programs with write or exec flags are not read-only", () => {
	const cases = [
		"rg --pre ./x.sh foo", "rg --pre=./x.sh foo", "fd . -x rm -rf", "fd -X rm", "fd --exec-batch rm", "sort -o out.txt in.txt",
		"sort -ro out.txt in.txt", "sort --compress-program=sh in.txt", "uniq a b", "find . -fprintf out x", "find . -okdir rm {} ;",
		"git log --output=x", "git diff --ext-diff", "git grep -O foo", "date -s 2020", "tree -o out", "file -C -m x", "less -o log.txt x",
		"ag --pager=sh foo",
	];
	test.each(cases)("local: %s", (cmd) => expect(verdict(cmd, [])).not.toBe("allow builtin"));
	test.each(cases)("trusted host: %s", (cmd) => expect(decide(`ssh build-mac ${cmd.replace(";", "")}`)?.decision).not.toBe("allow"));
	test("plain forms stay read-only", () => {
		for (const cmd of ["sort -n in.txt", "rg -n foo", "fd -e ts", "git log --oneline -n 3", "uniq in.txt", "date +%s", "tree -L 2"]) expect(verdict(cmd, [])).toBe("allow builtin");
	});
});

describe("host rules: parsing, S3, containment", () => {
	test("trust text and object forms", () => {
		expect(trust()).toEqual({ effect: "allow", tool: "bash", host: "build-mac", readonly: true });
		expect(rule({ host: "build-mac", readonly: true })).toEqual(trust());
		expect(parseRule("trust build-mac for read-only commands", env).rule).toEqual(trust());
		expect(parseRule("trust -oProxyCommand=x", env).rule).toBeUndefined();
		expect(parseRule({ host: "a b", program: "ls" }, env).rule).toBeUndefined();
		expect(parseRule({ host: "build-mac", readonly: true, program: "rm" }, env).rule).toBeUndefined();
	});

	test("S3: readonly needs a host; host rules are bash-only and pathless for now", () => {
		expect(checkS3(trust(), env).ok).toBe(true);
		expect(checkS3({ effect: "allow", tool: "bash", readonly: true }, env).ok).toBe(false);
		expect(checkS3({ effect: "allow", tool: "edit", host: "build-mac", pathGlob: "/tmp/**" }, env).ok).toBe(false);
		expect(checkS3({ effect: "allow", tool: "bash", host: "build-mac", program: "ls", pathGlob: "/tmp/**" }, env).ok).toBe(false);
		expect(checkS3({ effect: "allow", tool: "bash", host: "build-mac", program: "bash", extraArgs: true }, env).ok).toBe(false);
	});

	test("/guard edit round-trips host rules (text plus the old rule's host, as the manager passes it)", () => {
		const swift = rule({ program: "swift", argv: ["build"], extraArgs: true, host: "build-mac" });
		for (const old of [trust(), swift]) {
			const back = parseRule(ruleText(old, env), env, { pathGlob: old.pathGlob, ...(old.host ? { host: old.host } : {}) }).rule;
			expect(back).toEqual(old);
		}
	});

	test("contains and overlaps respect the host", () => {
		const local: Rule = { effect: "allow", tool: "bash", program: "ls", extraArgs: true };
		const onHost: Rule = { ...local, host: "build-mac" };
		expect(contains(local, onHost)).toBe(false);
		expect(contains(onHost, local)).toBe(false);
		expect(contains(trust(), onHost)).toBe(false);
		expect(contains(onHost, trust())).toBe(false);
		expect(contains(trust(), trust())).toBe(true);
		expect(contains(trust("build-mac"), trust("other"))).toBe(false);
		const denyAny: Rule = { effect: "deny", tool: "bash", program: "ls" };
		const denyOther: Rule = { ...denyAny, host: "other" };
		expect(overlaps(onHost, denyAny)).toBe(true);
		expect(overlaps(onHost, denyOther)).toBe(false);
		expect(overlaps(local, denyOther)).toBe(false);
		expect(conflicts([trust(), denyAny]).length).toBe(1);
	});
});

describe("ask card offers for host commands", () => {
	const plan = (command: string, rules: Rule[] = []) => {
		const d = decide(command, rules)!;
		return planOffers(d.subjects, d.parsed, rules, env, true);
	};
	test("read-only on one host: trust is offered and is the default; no project scope", () => {
		const p = plan("ssh build-mac 'tail -5 /tmp/a.log; ls /tmp'");
		expect(p.options.filter((o) => o.what === "trust").map((o) => [o.where, o.rules])).toEqual([
			["global", [trust()]],
			["session", [trust()]],
		]);
		expect(p.options.some((o) => o.where === "project")).toBe(false);
		expect(defaultWhat(p, "global")).toBe("trust");
	});
	test("a write on the host: no trust, host-scoped program rules instead", () => {
		const p = plan("ssh build-mac 'cd /tmp/app && swift build'");
		expect(p.options.some((o) => o.what === "trust")).toBe(false);
		const args = p.options.find((o) => o.where === "global" && o.what === "args");
		expect(args?.rules).toEqual([{ effect: "allow", tool: "bash", program: "swift", argv: ["build"], extraArgs: true, host: "build-mac" }]);
	});
	test("untrusted-looking forms still offer nothing", () => {
		expect(plan("ssh -p 2222 build-mac ls").options).toEqual([]);
		expect(plan("ssh build-mac 'ls; ssh other ls'").options).toEqual([]);
	});
	test("mixed hosts: no trust option", () => {
		expect(plan("ssh build-mac ls /tmp && ssh other ls /tmp").options.some((o) => o.what === "trust")).toBe(false);
	});
});

describe("expansion details", () => {
	const script = (cmd: string) => remoteScript(parseCommand(cmd, env.root, env).commands[0]);
	test("OpenSSH option order: options after the host are options, -- ends them", () => {
		expect(script("ssh build-mac -q ls -la")).toEqual({ host: "build-mac", script: "ls -la" });
		expect(script("ssh -- build-mac -q")).toEqual({ host: "build-mac", script: "-q" });
		expect(script("ssh build-mac")).toBeUndefined();
	});
	test("Remember examples see the remote commands too", () => {
		expect(coversText("ssh build-mac ls", [trust()], env.root, env)).toBe(true);
		expect(coversText("ssh build-mac 'ls; rm x'", [trust()], env.root, env)).toBe(false);
	});
});
