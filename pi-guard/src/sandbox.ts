import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { isIP } from "node:net";
import path from "node:path";
import type { Prepared } from "./decide.ts";
import { type Env, inProject, isSecretPath, offLimitsRoot, physical, tagsOf } from "./effects.ts";
import { protectedWrite } from "./harddeny.ts";
import { type SimpleCommand, hasLiteralArgv, resolveIn } from "./parse.ts";
import { hostname, REMOTE_ENV, remoteReadonly, remoteSetsDir, transportEndpoints } from "./remote.ts";
import { projectFileReview } from "./trusted-dirs.ts";

export interface Sandbox {
	name: string;
	user: string;
	host: string;
	port: number;
}

const NAME = /^[\w][\w.-]*$/;
export function isSandbox(value: unknown): value is Sandbox {
	return !!value && typeof value === "object" &&
		"name" in value && typeof value.name === "string" && NAME.test(value.name) &&
		"user" in value && typeof value.user === "string" && NAME.test(value.user) &&
		"host" in value && typeof value.host === "string" && isIP(value.host) !== 0 &&
		"port" in value && typeof value.port === "number" && Number.isInteger(value.port) && value.port > 0 && value.port <= 65535;
}

type ConfigDump = { stdout: string; stderr: string };
export type SshConfig = (argv: string[], cwd: string, transport: string) => ConfigDump | undefined;

function executable(name: string, cwd: string): string | undefined {
	const candidates = name.startsWith("/") ? [name] : process.env.PATH?.split(path.delimiter).map(dir => path.resolve(cwd, dir, name));
	for (const candidate of candidates ?? []) {
		try {
			fs.accessSync(candidate, fs.constants.X_OK);
			if (fs.statSync(candidate).isFile()) return candidate;
		} catch { /* Continue the shell's PATH search. */ }
	}
	return undefined;
}

const sshConfig: SshConfig = (argv, cwd, transport) => {
	const client = executable(transport, cwd);
	const program = path.basename(transport);
	if (!client || !["/usr/bin", "/bin", "/opt/homebrew/bin", "/usr/local/bin"].includes(path.dirname(client))) return undefined;
	// scp uses its compiled-in ssh; rsync normally looks up ssh on PATH. Cover the system
	// scp and matching OpenSSH clients, never run a project-provided ssh to probe a pin.
	const ssh = program === "ssh" ? client : "/usr/bin/ssh";
	if (program === "scp" && physical(client) !== physical("/usr/bin/scp")) return undefined;
	if (program === "rsync" && physical(executable("ssh", cwd) ?? "/") !== physical(ssh)) return undefined;
	const r = spawnSync(ssh, ["-G", "-vv", ...argv], { cwd, encoding: "utf8", timeout: 1500, maxBuffer: 256 * 1024, stdio: ["ignore", "pipe", "pipe"] });
	return r.status === 0 && !r.error ? r : undefined;
};

export function namesSandbox(endpoint: string, pin: Sandbox): boolean {
	const host = hostname(endpoint);
	return host === pin.name || host === pin.host;
}

function matchesPin(pin: Sandbox, dump: ConfigDump | undefined, copy: boolean): boolean {
	if (!dump) return false;
	// Copy clients construct their own SSH command line. Its command, session type, user and tags
	// may select a different Match block from the probe. Only unconditional Host config qualifies.
	if (copy && /checking match for/i.test(dump.stderr)) return false;
	const fields = new Map<string, string>();
	for (const line of dump.stdout.trimEnd().split("\n")) {
		const space = line.indexOf(" ");
		const key = line.slice(0, space);
		const value = line.slice(space + 1);
		if (/^(proxycommand|proxyjump|localcommand|remotecommand|knownhostscommand|controlpath|localforward|remoteforward|dynamicforward)$/.test(key) && value !== "none") return false;
		if (/^(forwardagent|forwardx11|tunnel)$/.test(key) && !["no", "false", "none"].includes(value)) return false;
		if (["hostname", "user", "port"].includes(key) && fields.has(key)) return false;
		fields.set(key, value);
	}
	return fields.get("hostname") === pin.host && fields.get("user") === pin.user && fields.get("port") === String(pin.port);
}

const FILE_COMMANDS = new Set(["mkdir", "touch", "rm", "rmdir", "mv", "cp", "chmod", "tee"]);
const BUILD_VERBS = new Map([
	["swift", ["build", "test"]], ["cargo", ["build", "test", "check"]], ["go", ["build", "test"]],
	["npm", ["test", "run"]], ["pnpm", ["build", "test", "run"]], ["bun", ["test", "run"]],
]);

const BUILD_FLAGS = new Set(["-c", "--configuration", "-j", "--jobs", "--filter", "--target", "--package-path", "--release",
	"--verbose", "-v", "--offline", "--locked", "--no-parallel", "--skip-build", "-run", "-scheme", "-project", "-workspace"]);

function sandboxCommand(c: SimpleCommand): boolean {
	if (c.dynamic || c.via.length || c.assigns.length || c.envSet.length) return false;
	if (c.redirects.some(r => ![">", ">>", ">&"].includes(r.op) || !r.target || /^\/dev\/(tcp|udp)\//.test(r.target))) return false;
	const tags = tagsOf(c, REMOTE_ENV);
	if (tags.has("net") || tags.has("remote-exec") || tags.has("inline-code") || tags.has("secret-read")) return false;
	if (remoteReadonly(c.redirects.length ? { ...c, redirects: [] } : c) || remoteSetsDir(c)) return true;
	if (c.argv0 !== c.program && c.argv0 !== "/bin/" + c.program && c.argv0 !== "/usr/bin/" + c.program) return false;
	// A shell, interpreter, wrapper or arbitrary helper can hide another destination.
	if (FILE_COMMANDS.has(c.program)) return c.args.every(a => /^[\w./+-]+$/.test(a));
	if (["uptime", "sw_vers", "id"].includes(c.program)) return !c.args.length;
	return (BUILD_VERBS.get(c.program)?.includes(c.args[0]) === true || c.program === "make" || c.program === "xcodebuild") &&
		c.args.every(a => a.startsWith("-") ? BUILD_FLAGS.has(a) : /^[\w./+]+[\w./+-]*$/.test(a));
}

interface Copy {
	host: string;
	source: string[];
	dest: string;
	upload: boolean;
}

const PLAIN_PATH = /^(?!-)[\w./+-]+$/;
function plainPath(word: string): boolean {
	return PLAIN_PATH.test(word) && !word.split("/").includes("..");
}

function copyEndpoints(c: SimpleCommand): Copy | undefined {
	let i = 0;
	let preserveModeOrTree = false;
	while (i < c.args.length && c.args[i].startsWith("-")) {
		const flags = c.args[i++];
		if (!(c.program === "scp" ? /^-[qvCrp]+$/ : /^-[qvzarpt]+$/).test(flags)) return undefined;
		if (/[arp]/.test(flags)) preserveModeOrTree = true;
	}
	const words = c.args.slice(i);
	if (words.length < 2) return undefined;
	const dest = words.pop()!;
	const remote = /^([\w.-]+(?:@[\w.-]+)?):([^:]+)$/;
	const target = remote.exec(dest);
	if (target && plainPath(target[2]) && words.every(plainPath)) return { host: target[1], source: words, dest: target[2], upload: true };
	// One exact remote file per download: no implicit host, source tree, glob or daemon.
	const source = words.length === 1 && remote.exec(words[0]);
	if (!preserveModeOrTree && source && plainPath(source[2]) && plainPath(dest)) return { host: source[1], source: [source[2]], dest, upload: false };
	return undefined;
}

function ordinarySource(word: string, cwd: string, env: Env): boolean {
	const file = resolveIn(cwd, word, env.home);
	if (!file || isSecretPath(file, env, true) || protectedWrite(file, env)) return false;
	const real = physical(file);
	if (!real || isSecretPath(real, env, true) || protectedWrite(real, env) || offLimitsRoot(real, env) ||
		[file, real].some(p => p.split("/").some(part => part.startsWith(".")))) return false;
	const st = fs.statSync(real, { throwIfNoEntry: false });
	return st?.isFile() === true && st.nlink === 1;
}

const DATA_NAME = /\.(?:txt|log|json|csv|tsv|md|png|jpe?g|pdf)$/i;
function ordinaryDownload(copy: Copy, cwd: string, env: Env): boolean {
	const from = copy.source[0];
	if (!DATA_NAME.test(from)) return false;
	let file = resolveIn(cwd, copy.dest, env.home);
	if (!file) return false;
	if (fs.statSync(file, { throwIfNoEntry: false })?.isDirectory()) file = path.join(file, path.basename(from));
	if (!DATA_NAME.test(file) || !inProject(file, env) || projectFileReview(file, env)) return false;
	const real = physical(file);
	if (!real || !DATA_NAME.test(real) || protectedWrite(real, env)) return false;
	// A new local file can inherit execute bits from the server. With no mode-preserving
	// options, both clients retain the permissions of an existing regular destination.
	const st = fs.lstatSync(file, { throwIfNoEntry: false });
	return st?.isFile() === true && st.nlink === 1 && (st.mode & 0o111) === 0;
}

/** Called only after hard-deny, monitor, saved deny/ask rules and provenance have had their say. */
export function sandboxCoverage(prep: Prepared, pins: Sandbox[], env: Env, otherwiseCovered: boolean, lookup: SshConfig = sshConfig): Sandbox | "unverified" | undefined {
	const parsed = prep.parsed;
	if (!parsed) return undefined;
	const endpoints = parsed.commands.flatMap(transportEndpoints);
	const pin = pins.find(entry => endpoints.some(host => namesSandbox(host, entry)));
	if (!pin) return undefined;
	const [endpoint] = endpoints;
	if (endpoints.length !== 1) return "unverified";
	if (endpoint.includes("@") && endpoint !== pin.user + "@" + hostname(endpoint)) return "unverified";
	if (!parsed.ok || parsed.commands.length !== 1 || parsed.detached) return "unverified";
	const c = parsed.commands[0];
	const cwd = c.cwd;
	if (!cwd || c.dynamic || c.assigns.length || c.envSet.length || c.via.length || c.piped || c.mayRepeat) return "unverified";
	if (c.argv0 !== c.program && c.argv0 !== "/usr/bin/" + c.program) return "unverified";
	if (!prep.command || !hasLiteralArgv(prep.command, c)) return "unverified";
	if (c.program === "ssh") {
		const r = prep.remotes?.[0];
		if (!r?.parsed.ok || r.parsed.detached || r.parsed.shellFeeders.length || c.args.includes("--") ||
			!prep.subjects.every(s => s.tool === "bash" && s.outer === c)) return "unverified";
		if (c.redirects.some(redir => redir.target === "/dev/null" && redir.word !== "/dev/null")) return "unverified";
		const covered = r.parsed.commands.every(sandboxCommand);
		if (!covered && !otherwiseCovered) return undefined;
		if (!matchesPin(pin, lookup(c.args, cwd, c.argv0), false)) return "unverified";
		return covered ? pin : undefined;
	}
	if (c.program !== "scp" && c.program !== "rsync") return "unverified";
	if (c.redirects.length) return undefined;
	if (c.program === "rsync" && Object.keys(process.env).some(key => key.startsWith("RSYNC_"))) return undefined;
	const copy = copyEndpoints(c);
	if (!copy || copy.host !== endpoint) return undefined;
	try {
		if (copy.upload ? !copy.source.every(s => ordinarySource(s, cwd, env)) : !ordinaryDownload(copy, cwd, env)) return undefined;
	} catch {
		return undefined;
	}
	const args = c.program === "scp" ? ["-s", "--", copy.host, "sftp"] : ["--", copy.host, "rsync"];
	return matchesPin(pin, lookup(args, cwd, c.argv0), true) ? pin : "unverified";
}
