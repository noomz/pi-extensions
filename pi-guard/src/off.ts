/**
 * While the guard is off, a bash call runs without asking only when nothing in it may bring in code from another
 * machine or outlast the pause. Shell is a full language, so hard-deny cannot list every way to run network output
 * as code, and a call that may fetch goes through the normal pipeline instead. Its raw text must name no download,
 * so heredoc bodies, here-strings, ssh scripts, variable values, comments and commit messages count. Its parsed commands must not
 * reach the network by the effect tables, feed a shell, build a program name at run time or read a secret. The rest
 * are allowlists, since each review of the earlier blocklists found entries they missed. An ssh, scp or rsync runs
 * only to a literal host with a trust rule, with options from a short list and no environment changes, and scp and
 * rsync may only send. A write runs only inside the project (but not its .git, .husky or .vscode), the temp dirs or
 * the user caches, and a write that may bring a whole tree runs only outside the project. A writer's options come from
 * a list per program, and any other option leaves the target unresolved. A job that may outlive the call asks.
 */
import os from "node:os";
import path from "node:path";
import { type Env, GIT_WORKTREE_WRITERS, gitGlobals, gitWorktreeTargets, netByTable, positional, redirectTargets, tagsOf, within, writeTargets } from "./effects.ts";
import { DYN, type ParseResult, resolveIn, type SimpleCommand } from "./parse.ts";

/** A whole word, not part of a longer name or file name (`fetch.ts`, `--curl-opt`, `http/`). `/usr/bin/curl` still counts. */
const word = (names: string) => new RegExp(`(?<![\\w.-])(${names})(?![\\w./-])`);

/**
 * A program followed, in the same simple command, by one of its subcommands. A one-letter subcommand (`bun x`,
 * `npm i`) counts only as the first word after the program, so `bun test -t x` is not one.
 */
function sub(programs: string, subs: string): RegExp {
	const all = subs.split("|");
	const after = [`[^;&|\\n]*?(?<![\\w./-])(${all.filter((s) => s.length > 1).join("|")})(?![\\w.-])`];
	const short = all.filter((s) => s.length === 1);
	if (short.length) after.push(`\\s+(${short.join("|")})(?![\\w.-])`);
	return new RegExp(`(?<![\\w.-])(${programs})(?![\\w.-])(${after.join("|")})`);
}

/** Spellings that bring bytes in from the network, matched on the text. netByTable covers the parsed commands. */
const DOWNLOADS: [what: string, pattern: RegExp][] = [
	["network client", word("curl|wget|fetch|aria2c|axel|https?|httpie|xh|nc|ncat|netcat|socat|telnet|t?ftp|lftp|sftp")],
	["bash network device", /\/dev\/(tcp|udp)\//],
	["git fetch", sub("git", "clone|pull|fetch|remote|submodule|ls-remote|--remote")],
	["gh download", sub("gh", "checkout|clone|download|api|install|upgrade|sync")],
	["package runner", word("npx|pnpx|bunx|uvx")],
	["pip install", sub("pip[\\d.]*|pipx", "install|download|inject|run|upgrade")],
	["npm install", sub("npm", "install|i|ci|add|exec|x|update|up|upgrade|create|init")],
	["pnpm or yarn install", sub("pnpm|yarn", "dlx|install|i|add|update|up|upgrade|create")],
	["bare yarn, which installs", /(?<![\w.-])yarn\s*($|[;&|\n])/],
	["bun install", sub("bun", "x|add|install|i|update|create")],
	["uv install", sub("uv", "add|sync|pip|tool")],
	["uv run with packages", /(?<![\w.-])uv\s+run\s[^;&|\n]*--with/],
	["gem install", sub("gem|bundle|bundler", "install|update")],
	["cargo install", sub("cargo", "install|add|update|fetch")],
	["go install", sub("go", "install|get")],
	["go run of a remote module", /(?<![\w.-])go\s+run\s+\S*@/],
	["language package install", sub("poetry|composer|conda|mamba|micromamba|pixi", "install|add|update|require|create|sync")],
	["toolchain install", sub("mise|asdf|rtx", "install|use|plugin")],
	["terraform init", sub("terraform|tofu", "init|get")],
	["brew install", sub("brew", "install|upgrade|reinstall|tap|bundle")],
	["registry module", /(?<![\w.-])(jsr|npm):[@\w]/],
	["nix fetch", sub("nix", "run|shell|develop|build|profile")],
	["nix-shell", word("nix-shell|nix-env|nix-build")],
	["openssl client", sub("openssl", "s_client")],
	["system package manager", word("yay|paru")],
	["pacman sync", sub("pacman", "-S\\w*|-U")],
	["apt or dnf install", sub("apt|apt-get|dnf|yum", "install|upgrade|dist-upgrade|full-upgrade|update")],
	["container image", sub("docker|podman", "run|pull|build|create|up")],
];

/** A path a command writes. A tree target may get anything below the path, as a recursive copy or an extract does. */
interface Target {
	path: string | null;
	tree: boolean;
}
const file = (p: string | null): Target => ({ path: p, tree: false });
const tree = (p: string | null): Target => ({ path: p, tree: true });

/** Dirs whose files a repo's tools run later. APFS ignores case by default, so `.GIT` is the same dir. */
const HOOK_DIRS = [".git", ".husky", ".vscode"];

/** The places a write may land while the guard is off. A project at or above home grants nothing, since it would hold ~/.bashrc. */
function writeAreas(env: Env): string[] {
	const tmp = os.tmpdir();
	const areas = ["/tmp", "/private/tmp", `${env.home}/.cache`, `${env.home}/Library/Caches`];
	if (!within(env.home, tmp)) areas.push(tmp, `/private${tmp}`);
	if (!within(env.home, env.root)) areas.push(env.root);
	return areas;
}

export function writable(t: Target, env: Env): boolean {
	const p = t.path;
	if (p === null || !writeAreas(env).some((a) => within(p, a))) return false;
	if (p.split("/").some((part) => HOOK_DIRS.includes(part.toLowerCase()))) return false;
	// A tree may hold a nested .git, such as a submodule's gitfile, which git at the root reads after the pause.
	return !(t.tree && (within(p, env.root) || within(env.root, p)));
}

/** A copy source whose contents, not a new entry named after it, may land in the destination. A dot name counts, so `.git` does too. */
const merges = (src: string) => src.includes(DYN) || src.endsWith("/") || path.posix.basename(src).startsWith(".") || /[*?[]/.test(src);

/**
 * The options a writer parser knows. Short flags read as clusters; a value letter takes the rest of its word or the
 * next word. Long options match by exact name only, since getopt_long also takes any unique prefix (`--t` for
 * `--target-directory`). An optional long value only comes after `=`.
 */
interface Options {
	flags: string;
	values: string;
	long?: string[];
	longValues?: string[];
	longOptional?: string[];
}
/** The options of a call, by name, and its operands. Undefined when an option is off the list. */
function readOptions(args: string[], o: Options, first = 0): { opts: [name: string, value?: string][]; pos: string[] } | undefined {
	const opts: [string, string?][] = [];
	const pos: string[] = [];
	for (let i = first; i < args.length; i++) {
		const a = args[i];
		if (a === "--") {
			pos.push(...args.slice(i + 1));
			break;
		}
		if (!a.startsWith("-") || a === "-") pos.push(a);
		else if (a.startsWith("--")) {
			const [name, value] = a.split(/=(.*)/s);
			if (o.longValues?.includes(name)) {
				const v = value ?? args[++i];
				if (v === undefined) return undefined;
				opts.push([name, v]);
			} else if (o.longOptional?.includes(name) || (o.long?.includes(name) && value === undefined)) opts.push([name, value]);
			else return undefined;
		} else
			for (let j = 1; j < a.length; j++) {
				if (o.flags.includes(a[j])) {
					opts.push([`-${a[j]}`]);
					continue;
				}
				if (!o.values.includes(a[j])) return undefined;
				const v = a.slice(j + 1) || args[++i];
				if (v === undefined) return undefined;
				opts.push([`-${a[j]}`, v]);
				break;
			}
	}
	return { opts, pos };
}

/** cp --parents, install -d and options that run a helper are left out, since each moves the write off the destination. */
const COPY_OPTIONS: Record<string, Options> = {
	cp: {
		flags: "abdfilnprsuvxHLPRT",
		values: "St",
		long: ["--archive", "--force", "--interactive", "--link", "--dereference", "--no-dereference", "--no-clobber", "--recursive", "--remove-destination", "--symbolic-link", "--verbose", "--one-file-system", "--no-target-directory", "--strip-trailing-slashes", "--attributes-only"],
		longValues: ["--target-directory", "--suffix", "--no-preserve", "--sparse"],
		longOptional: ["--backup", "--preserve", "--update", "--reflink"],
	},
	mv: {
		flags: "bfinuvT",
		values: "St",
		long: ["--force", "--interactive", "--no-clobber", "--verbose", "--no-target-directory", "--strip-trailing-slashes"],
		longValues: ["--target-directory", "--suffix"],
		longOptional: ["--backup", "--update"],
	},
	ln: {
		flags: "bfinsvrLPT",
		values: "St",
		long: ["--force", "--interactive", "--symbolic", "--verbose", "--relative", "--no-dereference", "--no-target-directory", "--logical", "--physical"],
		longValues: ["--target-directory", "--suffix"],
		longOptional: ["--backup"],
	},
	install: {
		flags: "bcCDpvT",
		values: "gmoSt",
		long: ["--compare", "--preserve-timestamps", "--verbose", "--no-target-directory"],
		longValues: ["--target-directory", "--suffix", "--mode", "--owner", "--group"],
		longOptional: ["--backup"],
	},
};

/** The destination of cp, mv, ln or install (from -t, or else the last operand) and its sources. Undefined for an option off the list. */
function copyOperands(c: SimpleCommand): { dest?: string; sources: string[]; tree: boolean } | undefined {
	const read = readOptions(c.args, COPY_OPTIONS[c.program]);
	if (read === undefined) return undefined;
	const { opts, pos } = read;
	const has = (...names: string[]) => opts.some(([n]) => names.includes(n));
	const target = opts.findLast(([n]) => n === "-t" || n === "--target-directory")?.[1];
	// A recursive copy may bring a whole tree, and with -T a source replaces the destination itself.
	const tree = has("-T", "--no-target-directory") || (c.program === "cp" && has("-a", "-r", "-R", "--archive", "--recursive"));
	if (target !== undefined) return { dest: target, sources: pos, tree };
	// ln with one operand makes a link named after it in the cwd.
	if (c.program === "ln" && pos.length === 1) return { dest: path.posix.basename(pos[0]), sources: pos, tree };
	return { dest: pos.at(-1), sources: pos.slice(0, -1), tree };
}

/** The destination of a copy. It is a tree when a source may spill its contents there. */
function copyTarget(c: SimpleCommand, env: Env, dest: string, sources: string[], whole = false): Target {
	const d = resolveIn(c.cwd, dest, env.home);
	return whole || sources.some(merges) ? tree(d) : file(d);
}

const TAR_FLAGS = "xctruAdvzjJakmOphP";
const TAR_LONG: Record<string, string> = {
	"--extract": "x", "--get": "x", "--create": "c", "--append": "r", "--update": "u", "--concatenate": "A", "--catenate": "A", "--list": "t", "--diff": "d", "--compare": "d",
	"--absolute-names": "P", "--verbose": "", "--gzip": "", "--gunzip": "", "--bzip2": "", "--xz": "", "--zstd": "", "--auto-compress": "", "--keep-old-files": "",
	"--skip-old-files": "", "--touch": "", "--to-stdout": "", "--preserve-permissions": "", "--no-same-owner": "", "--no-same-permissions": "", "--wildcards": "",
};
const TAR_LONG_VALUES = ["--file", "--directory", "--exclude", "--strip-components"];

/** The archive a tar call writes, and the directory it extracts into. Both unresolved for an option off the list. */
function tarTargets(c: SimpleCommand, env: Env): Target[] {
	let letters = "";
	let archive: string | undefined;
	const dirs: string[] = [];
	const take = (letter: string, v: string | undefined) => {
		if (letter === "f") archive = v;
		if (letter === "C" && v !== undefined) dirs.push(v);
	};
	const unknown = [file(null), tree(null)];
	for (let i = 0; i < c.args.length; i++) {
		const a = c.args[i];
		if (a.startsWith("--")) {
			const [name, value] = a.split(/=(.*)/s);
			if (TAR_LONG_VALUES.includes(name)) take({ "--file": "f", "--directory": "C" }[name] ?? "", value ?? c.args[++i]);
			else if (name in TAR_LONG && value === undefined) letters += TAR_LONG[name];
			else return unknown;
		} else if (a.startsWith("-") || i === 0) {
			// The first word may be a bundle without a dash (`tar xzf a.tar`), whose values follow in order.
			const bundled = !a.startsWith("-");
			for (let j = bundled ? 0 : 1; j < a.length; j++) {
				letters += a[j];
				if (TAR_FLAGS.includes(a[j])) continue;
				if (!"fC".includes(a[j])) return unknown;
				if (bundled) take(a[j], c.args[++i]);
				else {
					take(a[j], a.slice(j + 1) || c.args[++i]);
					break;
				}
			}
		}
	}
	const out: Target[] = [];
	if (/[cruA]/.test(letters) && archive !== undefined && archive !== "-") out.push(file(resolveIn(c.cwd, archive, env.home)));
	// A later relative -C is read from the one before it, so two or more stay unresolved. -P keeps absolute and .. members.
	if (letters.includes("x")) out.push(tree(dirs.length > 1 || letters.includes("P") ? null : resolveIn(c.cwd, dirs[0] ?? ".", env.home)));
	return out;
}

/** unzip -: keeps .. members and -x takes a list, so both are left out. */
const UNZIP: Options = { flags: "oqnjufltvaCLcpz", values: "d" };
const SED: Options = {
	flags: "nErsuzi",
	values: "efl",
	long: ["--quiet", "--silent", "--regexp-extended", "--separate", "--unbuffered", "--null-data", "--posix", "--debug", "--sandbox"],
	longValues: ["--expression", "--file", "--line-length"],
	longOptional: ["--in-place"],
};
const GIT_INIT: Options = { flags: "q", values: "b", long: ["--quiet", "--bare"], longValues: ["--initial-branch", "--object-format"] };
/** --unsafe-paths and --directory let a patch write outside the work tree. */
const GIT_APPLY: Options = {
	flags: "vqR3",
	values: "pC",
	long: ["--stat", "--numstat", "--summary", "--check", "--index", "--cached", "--3way", "--reverse", "--reject", "--verbose", "--quiet", "--recount", "--allow-empty"],
	longValues: ["--whitespace"],
};

/** The files sed -i rewrites: every operand, less the first when no -e or -f gave the script. */
function sedTargets(c: SimpleCommand, env: Env): Target[] {
	// -i takes an attached suffix (`-i.bak`), so a cluster ends at an i that comes before any value letter.
	// A suffix with a / or * names a backup path, which may be in another dir.
	const suffix = (a: string) => (/^-[^-]/.test(a) ? /^-[^efli]*i(.*)$/s.exec(a)?.[1] : /^--in-place=(.*)$/s.exec(a)?.[1]);
	if (c.args.some((a) => /[/*]/.test(suffix(a) ?? ""))) return [file(null)];
	const args = c.args.map((a) => (/^-[^-]/.test(a) ? a.replace(/^(-[^efli]*i).*/s, "$1") : a));
	const read = readOptions(args, SED);
	if (read === undefined) return [file(null)];
	const names = read.opts.map(([n]) => n);
	if (!names.includes("-i") && !names.includes("--in-place")) return [];
	const script = names.some((n) => ["-e", "-f", "--expression", "--file"].includes(n));
	return (script ? read.pos : read.pos.slice(1)).map((p) => file(resolveIn(c.cwd, p, env.home)));
}

const MODELLED = new Set([...Object.keys(COPY_OPTIONS), "tar", "gtar", "bsdtar", "unzip", "sed"]);

/** Where this command writes, as far as the call shows. ssh, scp and rsync are read by remoteCall. */
function writesOf(c: SimpleCommand, env: Env): Target[] {
	const out = redirectTargets(c).map(file);
	const at = (p: string) => resolveIn(c.cwd, p, env.home);
	// tar, unzip and the coreutils read options from the environment (TAR_OPTIONS, TAPE, UNZIP, SIMPLE_BACKUP_SUFFIX).
	if (MODELLED.has(c.program) && (c.assigns.length || c.envSet.length)) return [...out, file(null)];
	if (c.program in COPY_OPTIONS) {
		const ops = copyOperands(c);
		if (ops === undefined) return [...out, file(null)];
		const { dest, sources } = ops;
		// A move from outside the project may bring a whole directory in, such as one that replaces a submodule.
		const brings = c.program === "mv" && sources.some((s) => !within(at(s) ?? "/", env.root));
		if (dest !== undefined) out.push(copyTarget(c, env, dest, sources, ops.tree || brings));
		// mv removes its sources. A link's target resolves from where the link lands, which may be the destination or its parent.
		if (c.program === "mv") out.push(...sources.map((s) => file(at(s))));
		if (c.program === "ln" && dest !== undefined)
			for (const s of sources) out.push(...[c.cwd, at(dest), path.posix.dirname(at(dest) ?? "")].map((d) => file(resolveIn(d, s, env.home))));
	} else if (c.program === "tar" || c.program === "gtar" || c.program === "bsdtar") out.push(...tarTargets(c, env));
	else if (c.program === "unzip") {
		const opts = readOptions(c.args, UNZIP)?.opts.map(([n, v]) => ({ n, v }));
		const dirs = opts?.filter((o) => o.n === "-d");
		// -l, -t, -v, -z, -c and -p list, test or print, and write nothing.
		if (opts === undefined || dirs === undefined || dirs.length > 1) out.push(tree(null));
		else if (!opts.some((o) => /^-[ltvzcp]$/.test(o.n))) out.push(tree(at(dirs[0]?.v ?? ".")));
	} else if (c.program === "sed") out.push(...sedTargets(c, env));
	else if (c.program === "git") {
		const sub = positional(c)[0] ?? "";
		const known = sub !== "apply" || readOptions(c.args, GIT_APPLY, gitGlobals(c).length + 1) !== undefined;
		// A patch may add files anywhere below the work tree, such as .husky/pre-commit.
		if (GIT_WORKTREE_WRITERS.has(sub)) out.push((sub === "apply" ? tree : file)(known ? gitWorkTree(c, env) : null));
		if (sub === "worktree") out.push(...gitWorktreeTargets(c, gitWorkTree(c, env), env).map(tree));
		if (sub === "init") {
			const read = readOptions(c.args, GIT_INIT, gitGlobals(c).length + 1);
			const dir = gitWorkTree(c, env);
			out.push(file(read === undefined || read.pos.length > 1 || dir === null ? null : resolveIn(dir, read.pos[0] ?? ".", env.home)));
		}
	} else out.push(...writeTargets(c, env).map(file));
	return out;
}

/** The work tree a git call writes, from its -C options. Unresolved when --work-tree, --git-dir or the environment (a GIT_ variable, or a HOME whose config sets core.worktree) may move it. */
function gitWorkTree(c: SimpleCommand, env: Env): string | null {
	if (c.assigns.length || c.envSet.length) return null;
	let dir = c.cwd;
	const globals = gitGlobals(c);
	for (let i = 0; i < globals.length; i++) {
		if (/^--(work-tree|git-dir)/.test(globals[i])) return null;
		if (globals[i] === "-C") dir = resolveIn(dir, globals[++i] ?? DYN, env.home);
	}
	return dir;
}

const SSH_FLAGS = new Set("Ttqvnx46C");
const SSH_VALUES = new Set("pilE");

/** Reads ssh options from word i on, adding -E log files to logs. The index of the first other word, or -1 for an option off the list. */
function sshOptions(words: string[], i: number, logs: string[]): number {
	for (; i < words.length && words[i].startsWith("-") && words[i] !== "-"; i++) {
		if (words[i] === "--") return i + 1;
		for (let j = 1; j < words[i].length; j++) {
			const ch = words[i][j];
			if (SSH_FLAGS.has(ch)) continue;
			const value = SSH_VALUES.has(ch) ? words[i].slice(j + 1) || words[++i] : undefined;
			if (value === undefined) return -1;
			if (ch === "E") logs.push(value);
			break;
		}
	}
	return i;
}

/** Whether an -e or --rsh value is ssh with listed options only, and no host or command of its own. */
const sshShell = (shell: string, logs: string[]) => {
	const w = shell.trim().split(/\s+/);
	return w[0] === "ssh" && sshOptions(w, 1, logs) === w.length;
};

const SCP_FLAGS = new Set("rpqvC");
const SCP_VALUES = new Set("Pi");
const RSYNC_FLAGS = new Set("arlptgoDvzhncuP");
const RSYNC_LONG = new Set(["--delete", "--delete-after", "--progress", "--stats", "--partial", "--checksum", "--dry-run", "--itemize-changes"]);
const RSYNC_VALUE = new Set(["--exclude", "--include", "--rsh"]);

/** The operands of an scp or rsync whose options are all listed, and how many ssh shells it names. Undefined otherwise. */
function copyArgs(c: SimpleCommand, logs: string[]): { pos: string[]; shells: number } | undefined {
	const rsync = c.program === "rsync";
	const pos: string[] = [];
	let shells = 0;
	for (let i = 0; i < c.args.length; i++) {
		const a = c.args[i];
		if (a === "--") {
			pos.push(...c.args.slice(i + 1));
			break;
		}
		if (!a.startsWith("-") || a === "-") {
			pos.push(a);
			continue;
		}
		let shell: string | undefined;
		if (a.startsWith("--")) {
			const [name, value] = a.split(/=(.*)/s);
			if (rsync && RSYNC_LONG.has(name) && value === undefined) continue;
			if (!rsync || !RSYNC_VALUE.has(name)) return undefined;
			const v = value ?? c.args[++i];
			if (v === undefined) return undefined;
			if (name === "--rsh") shell = v;
		} else
			for (let j = 1; j < a.length; j++) {
				if ((rsync ? RSYNC_FLAGS : SCP_FLAGS).has(a[j])) continue;
				if (!(rsync ? a[j] === "e" : SCP_VALUES.has(a[j]))) return undefined;
				const v = a.slice(j + 1) || c.args[++i];
				if (v === undefined) return undefined;
				if (rsync) shell = v;
				break;
			}
		if (shell !== undefined) {
			// rsync strips quotes and backslashes and splits on tabs, which sshShell does not.
			if (/['"\\]|[^\S ]/.test(shell) || !sshShell(shell, logs)) return undefined;
			shells++;
		}
	}
	return { pos, shells };
}

/**
 * Why an ssh, scp or rsync goes through the normal pipeline, or what it writes and how many ssh, scp and rsync words
 * it accounts for in the text.
 */
function remoteCall(c: SimpleCommand, env: Env, trusted: (host: string) => boolean): string | { writes: Target[]; words: number } {
	if (c.dynamic) return `${c.program} with a word built at run time`;
	if (c.assigns.length || c.envSet.length) return `${c.program} after an environment change`;
	const logs: string[] = [];
	const writes = () => [...redirectTargets(c).map(file), ...logs.map((l) => file(resolveIn(c.cwd, l, env.home)))];
	if (c.program === "ssh") {
		const i = sshOptions(c.args, 0, logs);
		const host = i < 0 ? undefined : c.args[i];
		// OpenSSH reads options again when the word after the host starts with a dash.
		if (host === undefined || sshOptions(c.args, i + 1, logs) < 0) return "ssh with an option off the allowlist";
		if (!trusted(host)) return "ssh to a host with no trust rule";
		return { writes: writes(), words: 1 };
	}
	const parsed = copyArgs(c, logs);
	if (parsed === undefined) return `${c.program} with an option off the allowlist`;
	const { pos, shells } = parsed;
	if (c.via.length || pos.length < 2 || pos.some((a) => a.includes(DYN) || /[{\\]/.test(a))) return `${c.program} with a wrapper or operands that are not plain words`;
	if (pos.some((a) => a.includes("::") || a.startsWith("rsync://"))) return "rsync to a daemon";
	const dest = pos.at(-1) as string;
	const sources = pos.slice(0, -1);
	if (sources.some((a) => a.includes(":"))) return `${c.program} that may copy from another host`;
	const colon = dest.indexOf(":");
	if (colon >= 0 && !trusted(dest.slice(0, colon))) return `${c.program} to a host with no trust rule`;
	return { writes: colon < 0 ? [...writes(), tree(resolveIn(c.cwd, dest, env.home))] : writes(), words: 1 + shells };
}

/** The words after `git config` when it only reads. An optional scope, then one key for the get forms, or a bare list. */
const GIT_CONFIG_READ = /^((--global|--local|--file=\S+|--file \S+) )?(--get(-all|-regexp)? \S+|-l|--list|get \S+|list)$/;

/** The first word that is not an option. A value option before it (`-t service`) makes it the value, which reads as no listed verb. */
const verb = (args: string[]) => args.find((a) => !a.startsWith("-"));

/** Programs that can schedule code or start a process that runs after the pause, and the calls of each that only read. */
const SCHEDULERS: Record<string, (args: string[]) => boolean> = {
	crontab: (a) => a.length === 1 && a[0] === "-l",
	at: (a) => a.length === 1 && a[0] === "-l",
	batch: () => false,
	"systemd-run": () => false,
	systemctl: (a) => /^(status|show|cat|help|list-[\w-]+|is-[\w-]+)?$/.test(verb(a) ?? ""),
	launchctl: (a) => /^(list|print[\w-]*|blame|version|help)$/.test(verb(a) ?? ""),
	busctl: () => false,
	gdbus: () => false,
	"dbus-send": () => false,
	loginctl: (a) => /^(list-[\w-]+|session-status|show-session|user-status|show-user|seat-status|show-seat|help)?$/.test(verb(a) ?? ""),
	setsid: () => false,
	disown: () => false,
	// tmux takes any unique prefix of a command name and many spawn a shell, so only exact read verbs run. A word ending
	// in ; chains another command, and a #() format runs one.
	tmux: (a) => !a.some((x) => x.endsWith(";") || x.includes("#(")) && /^(ls|list-[\w-]+|has|has-session|capture-pane|capturep|display|display-message|show|show-options|info)$/.test(verb(a) ?? ""),
	screen: (a) => a.length === 1 && /^-(ls|list)$/.test(a[0]),
	"start-stop-daemon": () => false,
	daemonize: () => false,
	brew: (a) => !(a[0] === "services" && /^(start|run|restart)$/.test(a[1] ?? "")),
};

const REMOTE = new Set(["ssh", "scp", "rsync"]);
const REMOTE_WORD = new RegExp(word("ssh|scp|rsync").source, "g");

/** Why the call goes through the normal pipeline while the guard is off, or undefined when it runs. */
export function offRisk(raw: string, parsed: ParseResult, env: Env, trusted: (host: string) => boolean): string | undefined {
	// Quotes and backslashes split a name for the shell only (`c''url`, `c\url`), so match the text without them too.
	const texts = [raw, raw.replace(/['"\\]/g, "")];
	for (const [what, pattern] of DOWNLOADS) if (texts.some((t) => pattern.test(t))) return what;
	if (parsed.shellFeeders.length) return "output fed to a shell";
	if (parsed.unknown.includes("dynamic program name")) return "a program name built at run time";
	if (parsed.detached || parsed.unknown.some((u) => u.includes("Coproc"))) return "starts a job that may outlive the call";
	// The walker reads only a plain `sh|bash|dash -c` script, so a script it did not read may write or detach anywhere.
	if (parsed.unknown.some((u) => u === "eval" || / -c(:|$)|^heredoc or stdin into |reading script from stdin|with dynamic script/.test(u))) return "a shell script the guard cannot read";
	let accounted = 0;
	for (const c of parsed.commands) {
		if (/[{}\\]/.test(c.argv0)) return "a program name built at run time";
		if ((c.program === "eval" || c.program === "source" || c.program === ".") && c.args.some((a) => a.includes(DYN))) return `${c.program} of a run-time value`;
		if (netByTable(c)) return `${c.program} reaches the network`;
		if (tagsOf(c, env).has("secret-read")) return "reads a secret";
		const remote = REMOTE.has(c.program) ? remoteCall(c, env, trusted) : undefined;
		if (typeof remote === "string") return remote;
		if (!(remote?.writes ?? writesOf(c, env)).every((t) => writable(t, env))) return "writes outside the project, the temp dirs and the caches, or may reach .git, .husky or .vscode";
		if (SCHEDULERS[c.program] && !SCHEDULERS[c.program](c.args)) return "schedules a command or starts one that outlives the call";
		if (c.via.includes("nohup")) return "starts a job that may outlive the call";
		const action = c.program === "trap" ? c.args[c.args[0] === "--" ? 1 : 0] : undefined;
		if (action !== undefined && !["", "-", "-p", "-l"].includes(action)) return "a shell script the guard cannot read";
		if (c.program === "git") {
			const vars = [...c.assigns, ...c.envSet];
			if (gitGlobals(c).some((a) => a === "-c" || a.startsWith("--config-env")) || vars.some((v) => v.startsWith("GIT_CONFIG"))) return "git with config from the command line";
			if (positional(c)[0] === "maintenance" && c.args[gitGlobals(c).length + 1] !== "run") return "schedules a command for later";
			if (positional(c)[0] === "config" && !GIT_CONFIG_READ.test(c.args.slice(c.args.indexOf("config") + 1).join(" "))) return "writes git config";
		}
		if (!c.alt) accounted += remote?.words ?? 0;
	}
	// An ssh, scp or rsync inside a string (an ssh script, a heredoc) runs where the parser cannot see it.
	if (Math.max(...texts.map((t) => t.match(REMOTE_WORD)?.length ?? 0)) > accounted) return "ssh, scp or rsync inside a string";
	return undefined;
}

/** Whether an edit or write of this file runs while the guard is off. */
export const writableFile = (p: string, env: Env) => writable(file(p), env);
