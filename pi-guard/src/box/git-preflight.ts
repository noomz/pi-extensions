import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { protectedRel } from "../code-bearing.ts";
import { ambiguousSubcommand, type Env, gitArgs, gitBuiltin, onlySetsDir } from "../effects.ts";
import { gitRunDir } from "../git-review.ts";
import { commandGroups, type SimpleCommand } from "../parse.ts";
import { inRepo } from "./roots.ts";

export type Preflight = { ok: true } | { ok: false; why: string };

/** What a git command may write in the work tree: nothing to check, the changes of one rev, or more than git can list. */
type Reach = { kind: "box" } | { kind: "list"; sub: "merge" | "checkout"; rev: string } | { kind: "card" };

/** Subcommands that write the work tree in ways no object diff lists before they run. */
const UNLISTABLE = new Set(["rebase", "am", "pull", "cherry-pick", "revert", "restore", "apply", "read-tree", "checkout-index", "submodule", "bisect", "sparse-checkout"]);
const STASH_KEEPS_TREE = new Set(["list", "show", "drop", "clear", "create", "store"]);
const MERGE_FLAGS = new Set([
	"--no-edit", "--edit", "-e", "--no-ff", "--ff", "--ff-only", "--squash", "--no-squash", "--no-commit", "--commit",
	"--log", "--no-log", "-q", "--quiet", "--stat", "-n", "--no-stat", "--progress", "--no-progress", "-v", "--verbose",
]);
const CHECKOUT_FLAGS = new Set(["-q", "--quiet", "--detach", "-d", "--track", "--no-track", "--guess", "--no-guess", "--progress", "--no-progress"]);
/** Options that name a new branch; the branch starts at HEAD unless a rev follows. */
const CHECKOUT_BRANCH = new Set(["-b", "-B", "-c", "-C"]);

function mergeReach(a: string[]): Reach {
	const revs: string[] = [];
	for (let i = 1; i < a.length; i++) {
		const x = a[i];
		if (x === "-m" && a[i + 1] !== undefined) i++;
		else if (x.startsWith("--message=") || /^-m./.test(x) || MERGE_FLAGS.has(x)) continue;
		else if (x.startsWith("-")) return { kind: "card" };
		else revs.push(x);
	}
	return revs.length === 1 ? { kind: "list", sub: "merge", rev: revs[0] } : { kind: "card" };
}

function checkoutReach(a: string[]): Reach {
	const revs: string[] = [];
	for (let i = 1; i < a.length; i++) {
		const x = a[i];
		if (CHECKOUT_BRANCH.has(x) && a[i + 1] !== undefined) i++;
		else if (CHECKOUT_FLAGS.has(x)) continue;
		// "-", "--" and every other option: a pathspec, the previous branch, or a mode that merges or forces.
		else if (x.startsWith("-")) return { kind: "card" };
		else revs.push(x);
	}
	if (revs.length === 0) return { kind: "box" };
	return revs.length === 1 ? { kind: "list", sub: "checkout", rev: revs[0] } : { kind: "card" };
}

function reach(c: SimpleCommand): Reach {
	const a = gitArgs(c);
	const sub = a[0];
	if (sub === undefined) return { kind: "box" };
	if (ambiguousSubcommand(c) || !gitBuiltin(sub) || UNLISTABLE.has(sub)) return { kind: "card" };
	if (sub === "merge") return mergeReach(a);
	if (sub === "checkout" || sub === "switch") return checkoutReach(a);
	if (sub === "stash") return a[1] !== undefined && STASH_KEEPS_TREE.has(a[1]) ? { kind: "box" } : { kind: "card" };
	if (sub === "reset") return a.some((x) => ["--hard", "--keep", "--merge"].includes(x)) ? { kind: "card" } : { kind: "box" };
	if (sub === "worktree") return a[1] === "add" ? { kind: "card" } : { kind: "box" };
	return { kind: "box" };
}

/**
 * Only a plain cd may come before a listed command. Any other command, a read-only git one too (a pager, an fsmonitor
 * hook, diff --output), could change git's refs, config or environment first (reviews 26, 27).
 */
const movesOnly = (c: SimpleCommand) => ["cd", "pushd", "popd"].includes(c.program) && onlySetsDir(c);

const run = promisify(execFile);

/**
 * Object-only plumbing reads no work-tree file, so no filter or textconv runs. diff-tree reads the index, which would start
 * an fsmonitor hook from config the box can write, so fsmonitor is turned off here (review 25).
 */
async function git(dir: string, args: string[]): Promise<string> {
	const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("GIT_")));
	const { stdout } = await run("git", ["--no-pager", "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", dir, ...args], {
		timeout: 2000, maxBuffer: 1_000_000, env: { ...env, GIT_NO_LAZY_FETCH: "1", GIT_ALLOW_PROTOCOL: "", GIT_TERMINAL_PROMPT: "0" },
	});
	return stdout;
}

const configTrue = async (dir: string, key: string) => (await git(dir, ["config", "--type=bool", "--get", key]).catch(() => "")).trim() === "true";
const commit = async (dir: string, rev: string) => (await git(dir, ["rev-parse", "--verify", "--quiet", "--end-of-options", `${rev}^{commit}`])).trim();
const changed = async (dir: string, from: string, to: string) => (await git(dir, ["diff-tree", "-r", "-z", "--name-only", "--no-renames", from, to])).split("\0").filter(Boolean);

/** Root-relative paths the command would write; renames list both names. */
async function writes(dir: string, r: { sub: "merge" | "checkout"; rev: string }): Promise<string[]> {
	const head = await commit(dir, "HEAD");
	const rev = await commit(dir, r.rev);
	if (r.sub === "checkout") return changed(dir, head, rev);
	const base = (await git(dir, ["merge-base", head, rev])).trim();
	return [...new Set([...(await changed(dir, base, head)), ...(await changed(dir, base, rev))])];
}

/**
 * Before a call is boxed: refuse the box when a git command of it would write a protected file, since the box would
 * stop git halfway and leave the tree half-changed. Best effort, not a boundary: the box still walls what this misses.
 */
export async function gitPreflight(commands: SimpleCommand[] | undefined, env: Env, opts: { inflight: number }): Promise<Preflight> {
	let unsettled = opts.inflight > 0;
	// A group is one command and its copies for the other dirs the parser says it may run in.
	for (const group of commandGroups(commands ?? [])) {
		for (const c of group) {
			const why = c.program === "git" ? await check(c, env, unsettled) : undefined;
			if (why) return { ok: false, why };
		}
		if (!group.every(movesOnly)) unsettled = true;
	}
	return { ok: true };
}

/** Why this git command gets the card, or undefined to box it as today. */
async function check(c: SimpleCommand, env: Env, unsettled: boolean): Promise<string | undefined> {
	const r = reach(c);
	const sub = gitArgs(c)[0];
	if (r.kind === "card") return `git ${sub} may change files that cannot be listed before it runs`;
	if (r.kind === "box") return undefined;
	const dir = gitRunDir(c, env);
	// In a dir in no repo git stops before it writes anything.
	if (dir && !inRepo(dir)) return undefined;
	if (unsettled || c.mayRepeat) return `git ${sub} runs after or beside a command that may change what it writes`;
	// GIT_CONFIG_*, GIT_DIR, HOME and `env -S` change what git does; the preflight's own git runs without them (reviews 26, 27).
	if (c.via.length || c.assigns.length || c.envSet.length || c.dynamic) return `git ${sub} runs with a wrapper or variable the preflight cannot check`;
	// FETCH_HEAD may hold several heads, and only the first would be listed.
	if (r.sub === "merge" && r.rev === "FETCH_HEAD") return "git merge FETCH_HEAD may merge several heads, which cannot be listed before it runs";
	// Autostash writes dirty files back after the merge; the object diff does not list them (review 25).
	if (dir && r.sub === "merge" && (await configTrue(dir, "merge.autostash")))
		return "git merge with merge.autostash may write back files that cannot be listed before it runs";
	// The diff lists a submodule as one gitlink, not the files it would rewrite in it (review 26).
	if (dir && (await configTrue(dir, "submodule.recurse"))) return `git ${sub} with submodule.recurse may change submodule files that cannot be listed before it runs`;
	const paths = dir ? await writes(dir, r).catch(() => undefined) : undefined;
	if (!paths) return `git ${sub} ${r.rev}: pi-guard could not list what it would change`;
	const depth = (p: string) => p.split("/").length;
	const hits = paths.filter(protectedRel).sort((a, b) => depth(a) - depth(b) || (a < b ? -1 : 1));
	if (!hits.length) return undefined;
	const more = hits.length > 3 ? ` +${hits.length - 3}` : "";
	return `it would change ${hits.slice(0, 3).join(", ")}${more} (protected); git would stop halfway in the sandbox`;
}
