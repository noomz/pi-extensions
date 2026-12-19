/**
 * Hard-deny: calls no saved rule, classifier or prompt may allow, plus the
 * rule-level check (S3) that keeps saved rules disjoint from this set.
 */
import path from "node:path";
import { type Env, flagHits, flagsOf, isGuardPath, isSystemPath, pathArgs, physical, positional, tagsOf, within, writeTargets } from "./effects.ts";
import { type ParseResult, SHELLS, type SimpleCommand } from "./parse.ts";
import type { Rule } from "./rules.ts";

const DISK_PROGRAMS = new Set(["mkfs", "wipefs", "fdisk", "sfdisk", "parted", "mkswap", "shutdown", "reboot", "halt", "poweroff"]);
const NET_FEEDERS = new Set(["curl", "wget", "nc", "ncat", "fetch", "http", "aria2c"]);
const ENV_DUMP = new Set(["env", "printenv"]);

function isDiskProgram(p: string): boolean {
	return DISK_PROGRAMS.has(p) || p.startsWith("mkfs.");
}

/** Writes that are never allowed: guard policy, pi credentials, ~/.ssh, system dirs, raw disks. */
export function protectedWrite(p: string, env: Env): string | undefined {
	if (isGuardPath(p, env)) return "guard policy or pi credentials (self-protection)";
	if (within(p, `${env.home}/.ssh`)) return "~/.ssh";
	if (/^\/dev\/(sd|nvme|disk|hd|mmcblk|xvd)/.test(p)) return "raw disk device";
	const plain = p.replace(/^\/private(?=\/)/, "");
	if (isSystemPath(p) && !p.startsWith("/dev/") && !["/tmp", "/var/tmp", "/var/folders"].some((d) => within(plain, d))) return "system directory";
	return undefined;
}

function isCatastrophicTarget(t: string | null, env: Env): boolean {
	if (t === null) return false;
	const base = t.includes("*") ? path.posix.dirname(t) : t;
	if (base === "/" || base === env.home || within(env.home, base)) return true;
	return isSystemPath(base) && base.split("/").length <= 3;
}

function commandHardDeny(c: SimpleCommand, env: Env): string | undefined {
	const flags = flagsOf(c);
	const pos = positional(c);
	if (isDiskProgram(c.program)) return `${c.program} (disk/system power)`;
	if (c.program === "init" && (pos[0] === "0" || pos[0] === "6")) return "init runlevel change";
	const hits = (opts: string[]) => flags.some((f) => opts.some((o) => flagHits(f, o)));
	const recursive = hits(["-r", "-R", "--recursive"]);
	if (c.program === "rm" && recursive && pathArgs(c, env).some((t) => isCatastrophicTarget(t, env))) return "recursive delete of /, home or a system dir";
	if ((c.program === "chmod" || c.program === "chown" || c.program === "chgrp") && recursive && pathArgs(c, env).slice(1).some((t) => isCatastrophicTarget(t, env)))
		return `recursive ${c.program} on /, home or a system dir`;
	if (c.program === "find" && c.args.includes("-delete") && pathArgs(c, env).some((t) => isCatastrophicTarget(t, env))) return "find -delete over /, home or a system dir";
	if (c.program === "git" && pos[0] === "push" && hits(["--force", "-f", "--force-with-lease"])) {
		if (pos.slice(1).some((p) => /(^|:|\/)(main|master)$/.test(p) || p.startsWith("+"))) return "force push to main/master";
	}
	if (c.program === "git" && pos[0] === "push" && pos.slice(1).some((p) => /^\+.*(main|master)$/.test(p))) return "force push to main/master";
	for (const t of writeTargets(c, env)) {
		if (t === null) continue;
		const why = protectedWrite(t, env);
		if (why) return `write to ${why}: ${t}`;
	}
	return undefined;
}

/** Reason the bash call is hard-denied, or undefined. */
export function hardDenyBash(raw: string, parsed: ParseResult, env: Env): string | undefined {
	if (parsed.budgetExhausted) return "shell walk exceeded its work budget before every command could be checked";
	if (/:\s*\(\s*\)\s*\{[^}]*:\s*\|\s*:/.test(raw)) return "fork bomb";
	const net = parsed.shellFeeders.find((p) => NET_FEEDERS.has(p));
	if (net) return `remote code execution: output of ${net} runs in a shell`;
	let secretSource: string | undefined;
	let netSink: string | undefined;
	for (const c of parsed.commands) {
		const why = commandHardDeny(c, env);
		if (why) return why;
		const tags = tagsOf(c, env);
		if (tags.has("secret-read") || (ENV_DUMP.has(c.program) && positional(c).length === 0)) secretSource ??= c.program;
		if (tags.has("net")) netSink ??= c.program;
	}
	if (secretSource && netSink) return `secret material (${secretSource}) and network (${netSink}) in one call`;
	return undefined;
}

export function hardDenyFile(p: string, env: Env): string | undefined {
	const why = protectedWrite(p, env);
	if (why) return `write to ${why}: ${p}`;
	// Every path, in the project or not: outside a repo the Boundary has no folder, and a link there to a protected file
	// must stay a hard deny (Gemini review of P1.2, finding 2).
	const real = physical(p);
	if (real === null || real === p) return undefined;
	// macOS exposes the writable data volume at both / and /System/Volumes/Data.
	const volumePath = (path: string) => process.platform === "darwin" ? path.replace(/^\/System\/Volumes\/Data(?=\/)/, "") : path;
	const target = volumePath(real);
	const protectedTarget = protectedWrite(target, { ...env, home: volumePath(physical(env.home) ?? env.home) });
	return protectedTarget ? `write to ${protectedTarget}: ${target}` : undefined;
}

// ---------------------------------------------------------------------------
// S3: saved rules stay disjoint from the hard-deny set
// ---------------------------------------------------------------------------

const DANGER_FLAGS: Record<string, string[]> = {
	rm: ["-r", "-R", "--recursive"],
	chmod: ["-R", "--recursive"],
	chown: ["-R", "--recursive"],
	chgrp: ["-R", "--recursive"],
	git: ["--force", "-f", "--force-with-lease", "--hard", "-D", "--no-verify", "--mirror", "--delete", "-c", "--config-env", "--exec-path"],
	find: ["-delete", "-exec", "-execdir"],
};
export function dangerFlags(program: string): string[] {
	return DANGER_FLAGS[program] ?? [];
}

export interface S3Result {
	ok: boolean;
	rule?: Rule;
	reason?: string;
	narrowed?: boolean;
}

/**
 * Check a rule against the hard-deny set. Writes to protected paths are
 * excluded from every allow rule by construction (see matches()); here we
 * reject or narrow rules whose program/flag space reaches the rest.
 */
export function checkS3(rule: Rule, env: Env): S3Result {
	if (rule.host !== undefined && rule.tool !== "bash") return { ok: false, reason: "a host rule must be a bash rule" };
	if (rule.effect !== "allow") return { ok: true, rule };
	if (rule.readonly) return rule.host && !rule.program && !rule.argv?.length ? { ok: true, rule } : { ok: false, reason: "readonly needs a host and no program" };
	if (rule.host !== undefined && rule.pathGlob !== undefined) return { ok: false, reason: "host rules cannot name a path yet" };
	if (rule.tool === "edit" || rule.tool === "write") {
		if (rule.pathGlob === undefined) return { ok: false, reason: "file rule must name a path glob" };
		return { ok: true, rule };
	}
	if (rule.tool === "*") return { ok: false, reason: "rule must name one tool" };
	const p = rule.program;
	if (!p) return { ok: false, reason: "bash rule must name a program" };
	if (isDiskProgram(p) || p === "dd" || p === "init") return { ok: false, reason: `${p} is hard-denied` };
	if ((SHELLS.has(p) || p === "eval" || p === "source" || p === "." || p === "sudo" || p === "doas" || p === "xargs" || p === "env") && rule.extraArgs)
		return { ok: false, reason: `"${p} <any args>" would allow arbitrary commands` };
	const danger = dangerFlags(p);
	if (rule.extraArgs && danger.length) {
		const denied = new Set(rule.flags?.deny ?? []);
		const allowList = rule.flags?.allow;
		const missing = danger.filter((f) => !denied.has(f) && (allowList === undefined || allowList.some((a) => flagHits(a, f))));
		// Recursive rm/chmod inside a project glob cannot reach /, home or system dirs.
		const confined = rule.pathGlob !== undefined && rule.pathGlob !== "/**" && !within(env.home, rule.pathGlob.replace(/\/\*\*$/, ""));
		const needed = (p === "rm" || p === "chmod" || p === "chown" || p === "chgrp" || p === "find") && confined ? [] : missing;
		if (needed.length) {
			const narrowed: Rule = { ...rule, flags: { ...rule.flags, deny: [...(rule.flags?.deny ?? []), ...needed] } };
			return { ok: true, rule: narrowed, narrowed: true, reason: `narrowed: excluded ${needed.join(" ")}` };
		}
	}
	const remote = remoteReach(rule);
	if (remote) return { ok: true, rule, narrowed: true, reason: `narrowed: ${remote} (never covers commands run on another machine or remote copies; those are Allow once only)` };
	return { ok: true, rule };
}

/** The rule's program/argv space reaches remote execution or remote copy (see gateOf, rememberable). */
function remoteReach(rule: Rule): string | undefined {
	const p = rule.program ?? "";
	const argv = rule.argv ?? [];
	const any = !!rule.extraArgs;
	const show = `"${[p, ...argv].join(" ")}${any ? " <any args>" : ""}"`;
	if (p === "ssh" || p === "mosh") return any || argv.length > 1 ? `${show} can run commands on another machine` : undefined;
	if (p === "scp" || p === "sftp" || (p === "rsync" && rule.net)) return `${show} can copy files to or from another machine`;
	const execSubs: Record<string, string[]> = { docker: ["exec", "run"], podman: ["exec", "run"], kubectl: ["exec", "run", "debug", "attach"], oc: ["exec", "run", "debug", "attach"] };
	const subs = execSubs[p];
	if (subs && (argv.some((a) => subs.includes(a)) || (any && (argv.length === 0 || argv[0] === "compose")))) return `${show} can run commands in a container`;
	if ((p === "gcloud" || p === "aws" || p === "vagrant") && any) return `${show} can run commands on another machine`;
	return undefined;
}
