import type { Decision, Prepared } from "../decide.ts";
import { type Env, tagsOf, within } from "../effects.ts";
import type { SimpleCommand } from "../parse.ts";
import type { Outside } from "../route.ts";
import { expandRemote, remoteReadonly, remoteSetsDir, transportEndpoints } from "../remote.ts";
import type { BoxCtx, BoxVerdict } from "./types.ts";
import { doorServed } from "../door/served.ts";

/** Stages (and user ask rules) that no box may replace: the call keeps its verdict and card. */
const NEVER_BOXED = new Set<Decision["stage"]>(["hard-deny", "monitor", "deny-rule", "provenance", "script-changed"]);
/** The only stages whose final ask the box may replace. */
const BOXABLE_STAGES = new Set<Decision["stage"]>(["fallback", "jev"]);

/** The parsed commands, always read from the prepared call so boxable and followsBox see the same ones. */
const commandsOf = (prep: Prepared) => prep.parsed?.commands ?? [];

/** ssh -G, -V and -Q only print local configuration or capabilities and never connect, so their host is no remote. */
const localSshQuery = (c: SimpleCommand) => c.program === "ssh" && c.args.some((a) => /^-[GVQ]+$/.test(a));

/** Every ssh command of the call is door-served, and there is at least one (prepared remotes come from ssh commands). */
const sshAllServed = (prep: Prepared, served: (c: SimpleCommand) => boolean) => {
	const ssh = commandsOf(prep).filter((c) => c.program === "ssh");
	return ssh.length > 0 && ssh.every(served);
};
/** served: a command a ready door serves (T23, D5); its remote reach goes through the door, so it is no reason here. */
const remoteCall = (d: Decision, prep: Prepared, env: Env, served: (c: SimpleCommand) => boolean = () => false) =>
	(!!prep.remotes?.length && !sshAllServed(prep, served)) ||
	!!prep.transports?.some((s) => s.tool !== "bash" || (!localSshQuery(s.cmd) && !served(s.cmd))) ||
	d.subjects.some((s) => s.tool === "bash" && s.host !== undefined && !served(s.outer ?? s.cmd)) ||
	commandsOf(prep).some((c) => tagsOf(c, env).has("remote-exec") && !served(c));

/**
 * Programs that cannot work in the box, so a boxed run only wastes a try (feedback F1, F4, 2026-12-16): ps is setuid,
 * which the kernel refuses to exec in a sandbox; pgrep needs sysmond, a Mach service the box denies; herdr dials its
 * server's socket, which the box must not reach (the server types into other panes). They stay questions (V17).
 */
export const HOST_ONLY: Record<string, string> = {
	ps: "ps is a setuid program, which cannot run in the sandbox",
	pgrep: "pgrep needs a system service the sandbox denies",
	herdr: "herdr needs its server's socket, which the sandbox refuses",
};
export function hostOnly(prep: Prepared, doors?: ReadonlySet<string>): string | undefined {
	// T23 (D5): a command a ready door serves reaches the host through it, so it is no reason to leave the box.
	const c = commandsOf(prep).find((x) => HOST_ONLY[x.program] && !doorServed(x, doors));
	return c && HOST_ONLY[c.program];
}

const inRoot = (cwd: string, env: Env) => [env.root, ...(env.roots ?? []), ...(env.worktrees ?? [])].some((r) => within(cwd, r));

/**
 * Open question 16 of the T22 plan: false follows give-up 1, so a classifier ask whose cwd is outside the project runs
 * boxed (writes outside the boundary wall); true keeps its card (owner overrule).
 */
export const OUTSIDE_ROOT_KEEPS_CARD = false;

/**
 * SPEC-boundary V34 (T22): why the call needs what the box cannot give, classified as at aeb7e07: another host, the
 * network, a host program, or a push or publish (the tags followsBox reads; npm run publish sets publish without net).
 */
export function outsideReason(d: Decision, prep: Prepared, env: Env, cwd: string, doors?: ReadonlySet<string>): Outside {
	// T23 (D5): ssh, scp, rsync and git remote commands a ready door serves reach the host through it (P2.2).
	const served = (c: SimpleCommand) => doorServed(c, doors);
	if (remoteCall(d, prep, env, served)) return "remote";
	const tags = commandsOf(prep).filter((c) => !served(c)).map((c) => tagsOf(c, env));
	if (tags.some((t) => t.has("net"))) return "net";
	if (hostOnly(prep, doors)) return "host-only";
	if (tags.some((t) => t.has("push") || t.has("publish"))) return "publish";
	if (OUTSIDE_ROOT_KEEPS_CARD && d.decision === "ask" && !inRoot(cwd, env)) return "outside-root";
	return undefined;
}

/** Spec §5: may this decision's ask run in the box instead of showing a card? */
export function boxable(d: Decision, prep: Prepared, ctx: BoxCtx): BoxVerdict {
	const no = (why: Exclude<BoxVerdict, { ok: true }>["why"]): BoxVerdict => ({ ok: false, why });
	if (!ctx.enabled) return no("off");
	if (prep.command === undefined) return no("not-bash");
	if (NEVER_BOXED.has(d.stage) || d.forcedAsk) return no("stage");
	if (d.decision !== "ask") return no("not-ask");
	if (!BOXABLE_STAGES.has(d.stage)) return no("stage");
	// A call that did not parse is boxable on purpose: it has no tags to read, and the box is what contains it.
	const out = outsideReason(d, prep, ctx.env, ctx.cwd);
	if (out === "remote" || out === "net" || out === "host-only") return no(out);
	if (!inRoot(ctx.cwd, ctx.env)) return no("outside-root");
	if (ctx.needsOutside(prep.command)) return no("needs-outside");
	return { ok: true };
}

/** Spec §14, box what follows: an allowed bash call that may change files and does not leave the machine. */
export function followsBox(d: Decision, prep: Prepared, env: Env): boolean {
	if (prep.command === undefined || d.decision !== "allow" || remoteCall(d, prep, env)) return false;
	const tags = commandsOf(prep).map((c) => tagsOf(c, env));
	if (tags.some((t) => t.has("net") || t.has("remote-exec") || t.has("push") || t.has("publish"))) return false;
	return tags.some((t) => !t.has("readonly"));
}

/** Programs that run code the project defines (hooks, scripts, build files, lockfile installs) when they reach the net or publish. */
export const PROJECT_CODE: ReadonlySet<string> = new Set(["git", "npm", "pnpm", "yarn", "bun", "npx", "bunx", "pnpx", "node", "deno", "pip", "pip3", "pipx", "uv", "uvx", "poetry", "cargo", "go", "swift", "make", "gradle", "mvn", "bundle", "gem", "composer", "dotnet", "mise", "docker", "podman", "just", "rake", "bazel", "cmake", "terraform", "brew"]);

/** scp or rsync whose destination is another host and whose sources include a local path: the project's files leave this machine. */
function uploads(c: SimpleCommand): boolean {
	if ((c.program !== "scp" && c.program !== "rsync") || transportEndpoints(c).length === 0) return false;
	const operands = c.args.filter((a) => !a.startsWith("-"));
	const isRemote = (a: string) => /^([\w.-]+@)?[\w.-]+:/.test(a) || /^(rsync|scp|sftp|ssh):\/\//.test(a);
	const dest = operands.at(-1);
	return dest !== undefined && isRemote(dest) && operands.slice(0, -1).some((a) => !isRemote(a));
}

/** A plain ssh call that expands to remote commands runs code only if one of them is not read-only; any other remote-exec stays opaque. */
function remoteRunsCode(c: SimpleCommand, env: Env): boolean {
	const r = expandRemote(c);
	if (!r) return tagsOf(c, env).has("remote-exec");
	return !r.parsed.ok || r.parsed.commands.some((rc) => !remoteSetsDir(rc) && !remoteReadonly(rc));
}

/**
 * Spec §14, narrowed: after a boxed run, an allowed call gets a card only when it can run code from this Mac's
 * project: it uploads local files, runs a remote command that is not read-only, or reaches the net, pushes or
 * publishes through a program that runs project-defined code.
 */
export function cardedAfterBox(d: Decision, prep: Prepared, env: Env): boolean {
	if (prep.command === undefined || d.decision !== "allow") return false;
	return commandsOf(prep).some((c) => {
		if (uploads(c) || remoteRunsCode(c, env)) return true;
		const t = tagsOf(c, env);
		return PROJECT_CODE.has(c.program) && (t.has("net") || t.has("push") || t.has("publish")) && !t.has("readonly");
	});
}
