import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { promisify } from "node:util";
import { type GitInfo, redact } from "./context.ts";
import { type Env, gitGlobals, gitReviewKind, onlySetsDir, physical, standardProgram, within } from "./effects.ts";
import { callKeepsEnv } from "./forge.ts";
import type { ParseResult, SimpleCommand } from "./parse.ts";
import type { Subject } from "./rules.ts";

export interface GitReview {
	kind: "commit" | "push" | "other";
	cwd: string;
	args: string[];
}

/** Other commands could change the index, refs or environment after this snapshot. */
export function reviewTarget(subjects: Subject[], parsed: ParseResult | undefined, env: Env, command: string): GitReview | undefined {
	if (!parsed?.ok || parsed.detached) return undefined;
	const actions = subjects.filter(s => s.tool !== "bash" || !onlySetsDir(s.cmd));
	const s = actions[0];
	if (actions.length !== 1 || s?.tool !== "bash" || s.host || (!s.envFixed && !callKeepsEnv(command, parsed, true))) return undefined;
	const c = s.cmd;
	const kind = gitReviewKind(c);
	if (c.program !== "git" || !kind || c.dynamic || c.assigns.length || c.via.length || c.redirects.length || !standardProgram(c)) return undefined;
	const cwd = gitRunDir(c, env);
	if (!cwd) return undefined;
	return { kind, cwd, args: c.args.slice(gitGlobals(c).length + 1) };
}

/** The real dir a git command runs in, with each -C applied in order; null for other globals or a dir outside the project. */
export function gitRunDir(c: SimpleCommand, env: Env): string | null {
	if (!c.cwd) return null;
	let cwd = c.cwd;
	const globals = gitGlobals(c);
	for (let i = 0; i < globals.length; i++) {
		if (globals[i] === "--no-pager") continue;
		if (globals[i] !== "-C" || globals[i + 1] === undefined) return null;
		// Preserve '..' until realpath so a symlink followed by '..' resolves as git's chdir does.
		const dir = globals[++i];
		cwd = path.isAbsolute(dir) ? dir : `${cwd}/${dir}`;
	}
	const real = physical(cwd);
	if (!real || ![env.root, ...(env.roots ?? [])].some(root => {
		const base = physical(root);
		return base !== null && within(real, base);
	})) return null;
	return real;
}

const run = promisify(execFile);
const patchOptions = ["--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", "--ignore-submodules=none", "--submodule=short"];
async function git(cwd: string, args: string[]): Promise<string> {
	const options = ["--no-pager", "--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "diff.relative=false", "-C", cwd];
	const { stdout } = await run("git", [...options, ...args], {
		timeout: 2000, maxBuffer: 256_000, env: { ...process.env, GIT_CONFIG: undefined, GIT_ALLOW_PROTOCOL: "", GIT_NO_LAZY_FETCH: "1" },
	});
	return stdout;
}

/** Inspect effective key names, including includes, without reading helper command lines. */
async function configKeys(cwd: string) {
	const fields = (await git(cwd, ["config", "--show-scope", "--null", "--name-only", "--list"])).split("\0");
	const keys = [];
	for (let i = 0; i + 1 < fields.length; i += 2) keys.push({ scope: fields[i], name: fields[i + 1] });
	return keys;
}

export function hasWorktreeFilter(keys: { scope: string; name: string }[]): boolean {
	return keys.some(({ scope, name }) =>
		(scope === "local" || scope === "worktree" || scope === "command") && /^filter\..*\.(clean|process)$/s.test(name));
}

export async function readGitInfo(cwd: string): Promise<GitInfo | undefined> {
	try {
		const branch = (await git(cwd, ["branch", "--show-current"])).trim();
		if (hasWorktreeFilter(await configKeys(cwd))) return { branch };
		const status = await git(cwd, ["status", "--porcelain"]);
		const lines = status.split("\n").filter(Boolean);
		const mod = lines.filter(l => !l.startsWith("??")).length;
		const files = lines.slice(0, 8).map(l => l.slice(3)).join(", ");
		return { branch, dirty: lines.length ? `${mod} modified, ${lines.length - mod} untracked: ${files}` : "clean" };
	} catch {
		return undefined;
	}
}

export const hasBinaryPatch = (patch: string) => /^(?:Binary files .* differ|GIT binary patch)$/m.test(patch);

export function commitSource(args: string[]): "--cached" | "HEAD" | undefined {
	let source: "--cached" | "HEAD" = "--cached";
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a === "-a" || a === "--all") source = "HEAD";
		else if (a.startsWith("-am")) {
			source = "HEAD";
			if (a === "-am" && args[++i] === undefined) return undefined;
		} else if (a === "-m" || a === "--message" || a === "-F" || a === "--file") {
			if (args[++i] === undefined) return undefined;
		} else if (!/^(?:-m.+|--message=.*|--file=.*|-s|--signoff|--no-edit|--allow-empty|--allow-empty-message)$/s.test(a)) return undefined;
	}
	return source;
}

const branchName = /^(?!.*\.\.)(?!.*\/\/)[\w][\w./-]*$/;

/** Read an actual destination ref without connecting to a server or running a remote helper. */
async function pushRange(cwd: string, args: string[]): Promise<string | undefined> {
	if (args.some(a => /^--(?:receive-pack|exec)(?:=|$)/.test(a))) return undefined;
	const operands = args.filter(a => a !== "-u" && a !== "--set-upstream");
	if (operands.length > 2) return undefined;
	let [remote, spec] = operands;
	const head = async () => (await git(cwd, ["symbolic-ref", "HEAD"])).trim();
	let source: string;
	let destination: string;
	if (!spec) {
		const branch = await head();
		const configured = (await git(cwd, ["for-each-ref", "--format=%(push:remotename)", branch])).trim();
		if (!configured || (remote && remote !== configured)) return undefined;
		remote = configured;
		const mode = (await git(cwd, ["config", "--default", "simple", "--get", "push.default"])).trim();
		if (!["simple", "current", "upstream", "tracking"].includes(mode)) return undefined;
		const upstream = (await git(cwd, ["for-each-ref", "--format=%(upstream:remotename)%09%(upstream:remoteref)", branch])).trimEnd().split("\t");
		if (mode !== "current" && (upstream[0] !== remote || !upstream[1] || (mode === "simple" && upstream[1] !== branch))) return undefined;
		source = branch;
		destination = mode === "tracking" || mode === "upstream" ? upstream[1] : branch;
	} else {
		const [src, dst, ...rest] = spec.split(":");
		if (rest.length || !branchName.test(src) || (dst !== undefined && !branchName.test(dst))) return undefined;
		source = src === "HEAD" ? await head() : (await git(cwd, ["rev-parse", "--symbolic-full-name", "--verify", src])).trim();
		destination = dst === undefined ? source : dst.startsWith("refs/") ? dst : `refs/heads/${dst}`;
	}
	if (!/^[\w][\w.-]*$/.test(remote) || !source.startsWith("refs/heads/") || !destination.startsWith("refs/heads/")) return undefined;
	const [fetchUrls, pushUrls, mirror, followTags, mapping, keys] = await Promise.all([
		git(cwd, ["remote", "get-url", "--all", remote]),
		git(cwd, ["remote", "get-url", "--push", "--all", remote]),
		git(cwd, ["config", "--bool", "--default", "false", "--get", `remote.${remote}.mirror`]),
		git(cwd, ["config", "--bool", "--default", "false", "--get", "push.followTags"]),
		git(cwd, ["config", "--default", "", "--get", `remote.${remote}.push`]),
		configKeys(cwd),
	]);
	const url = pushUrls.replace(/\n$/, "");
	if (fetchUrls !== pushUrls || /[\r\n]/.test(url) || mirror.trim() !== "false" || followTags.trim() !== "false" || mapping.trim()) return undefined;
	if (/^[a-z][a-z0-9+.-]*::/i.test(url) || keys.some(({ name }) => name === `remote.${remote}.vcs` || name === `remote.${remote}.receivepack`)) return undefined;
	const dir = url.startsWith("file://") ? fileURLToPath(url) : url;
	if (!path.isAbsolute(dir)) return undefined;
	const gitDir = (await git(cwd, ["rev-parse", "--resolve-git-dir", dir]).catch(() => git(cwd, ["rev-parse", "--resolve-git-dir", path.join(dir, ".git")]))).trim();
	const [from, to] = await Promise.all([
		git(cwd, ["--git-dir", gitDir, "show-ref", "--verify", "--hash", destination]),
		git(cwd, ["show-ref", "--verify", "--hash", source]),
	]);
	return `${from.trim()}..${to.trim()}`;
}

/**
 * Codex review 2, C4: every path a git patch names, from its diff --git, ---, +++, rename and copy header lines (with
 * --no-renames a rename is a delete and an add). A diff --git name holding " b/" counts in every reading. Undefined when a
 * name is C-quoted or a header line cannot be read: the caller treats the patch as touching a protected file.
 */
export function patchPaths(patch: string): string[] | undefined {
	const out = new Set<string>();
	let header = false;
	for (const line of patch.split("\n")) {
		if (line.startsWith("diff --git ")) {
			header = true;
			const rest = line.slice("diff --git ".length);
			if (rest.includes('"') || !rest.startsWith("a/")) return undefined;
			let found = false;
			for (let i = rest.indexOf(" b/"); i >= 0; i = rest.indexOf(" b/", i + 1)) {
				out.add(rest.slice(2, i));
				out.add(rest.slice(i + 3));
				found = true;
			}
			if (!found) return undefined;
		} else if (line.startsWith("@@")) header = false;
		else if (header && (line.startsWith("--- ") || line.startsWith("+++ "))) {
			const name = line.slice(4).replace(/\t$/, "");
			if (name === "/dev/null") continue;
			if (!/^[ab]\//.test(name)) return undefined;
			out.add(name.slice(2));
		} else if (header && /^(rename|copy) (from|to) /.test(line)) {
			const name = line.replace(/^(rename|copy) (from|to) /, "");
			if (name.startsWith('"')) return undefined;
			out.add(name);
		}
	}
	return [...out];
}

function outgoingPatch(cwd: string, range: string) {
	return git(cwd, ["log", "--format=", "--no-show-signature", "--root", "--patch", "--diff-merges=first-parent", ...patchOptions, range, "--"]);
}

export async function readGitDiff({ kind, cwd, args }: GitReview): Promise<string | undefined> {
	try {
		if (kind === "commit") {
			const source = commitSource(args);
			if (source === "HEAD" && hasWorktreeFilter(await configKeys(cwd))) return undefined;
			return source && await git(cwd, ["diff", source, ...patchOptions, "--"]);
		}
		if (kind !== "push") return undefined;
		const range = await pushRange(cwd, args);
		return range && await outgoingPatch(cwd, range);
	} catch {
		return undefined;
	}
}

/** The tainted push card uses the same outgoing commits as the classifier. */
export async function pushSummary(review: GitReview | undefined) {
	if (review?.kind !== "push") return undefined;
	try {
		const { cwd, args } = review;
		const range = await pushRange(cwd, args);
		if (!range) return undefined;
		const [patch, count, names, stat] = await Promise.all([
			outgoingPatch(cwd, range),
			git(cwd, ["rev-list", "--count", range, "--"]),
			git(cwd, ["log", "--format=", "--name-only", "--diff-merges=first-parent", range, "--"]),
			git(cwd, ["log", "--oneline", "--stat", "--no-show-signature", ...patchOptions, "-20", range, "--"]),
		]);
		return {
			commits: Number(count.trim()), files: [...new Set(names.split("\n").filter(Boolean))],
			binary: hasBinaryPatch(patch), secretFound: redact(patch) !== patch, lines: redact(stat).split("\n").filter(Boolean).slice(0, 30),
		};
	} catch {
		return undefined;
	}
}
