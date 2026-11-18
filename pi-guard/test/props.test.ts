/**
 * Property tests: random commands against an oracle of real effects written
 * from the man pages, kept apart from the guard's own effect table.
 * PROPS_RUNS sets the run count (default 2000; CI uses 10000).
 */
import { describe, expect, test } from "bun:test";
import fc from "fast-check";
import { analyse, type Decision } from "../src/decide.ts";
import { checkS3 } from "../src/harddeny.ts";
import { TraceMonitor } from "../src/monitor.ts";
import { candidate, planOffers, type What } from "../src/offers.ts";
import { parseCommand, type SimpleCommand } from "../src/parse.ts";
import { risky } from "../src/provenance.ts";
import { bashSubjects } from "../src/remote.ts";
import { contains, matches, parseRule, type Rule, type Subject } from "../src/rules.ts";

const env = { root: "/home/dev/proj", home: "/home/dev" };
const runs = Number(process.env.PROPS_RUNS ?? 2000);
const opts = { numRuns: runs };
const TIMEOUT = 120_000;

// ---------------------------------------------------------------------------
// Oracle
// ---------------------------------------------------------------------------

const WRITERS = new Set(["rm", "rmdir", "mv", "cp", "touch", "mkdir", "ln", "tee", "chmod", "chown", "truncate", "dd", "install", "shred", "unlink"]);
const FIND_ACTIONS = new Set(["-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"]);
const short = (args: string[], letters: string) =>
	args.some((a) => /^-[a-zA-Z]/.test(a) && !a.startsWith("--") && [...letters].some((ch) => a.slice(1).replace(/[^a-zA-Z].*$/, "").includes(ch)));
const long = (args: string[], names: string[]) => args.some((a) => names.includes(a.split("=")[0]));

/** Writes a file, runs another program, or changes system state, per the program's manual. */
function knownEffect(c: SimpleCommand): string | undefined {
	const a = c.args;
	const pos = a.filter((x) => !x.startsWith("-"));
	if (c.via.some((v) => v === "sudo" || v === "doas") || c.program === "sudo" || c.program === "su") return "root";
	if (WRITERS.has(c.program)) return "writer";
	if (c.redirects.some((r) => /^(>|>>|>\||&>|&>>)$/.test(r.op) && r.target !== "/dev/null" && !r.target?.startsWith("&"))) return "redirect";
	switch (c.program) {
		case "sort":
			return short(a, "o") || long(a, ["--output", "--compress-program"]) ? "sort -o" : undefined;
		case "uniq":
			return pos.length > 1 ? "uniq OUT" : undefined;
		case "tree":
			return short(a, "o") ? "tree -o" : undefined;
		case "find":
			return a.some((x) => FIND_ACTIONS.has(x)) ? "find action" : undefined;
		case "fd":
			return short(a, "xX") || long(a, ["--exec", "--exec-batch"]) ? "fd exec" : undefined;
		case "rg":
			return long(a, ["--pre"]) ? "rg --pre" : undefined;
		case "ag":
			return long(a, ["--pager"]) ? "ag --pager" : undefined;
		case "git":
			return long(a, ["--output", "--ext-diff", "--open-files-in-pager"]) || short(a, "O") || !["status", "log", "diff", "show", "grep"].includes(pos[0] ?? "") ? "git" : undefined;
		case "date":
			return short(a, "s") || long(a, ["--set"]) ? "date -s" : undefined;
		case "file":
			return short(a, "C") || long(a, ["--compile"]) ? "file -C" : undefined;
		case "less":
			return short(a, "oO") || long(a, ["--log-file", "--LOG-FILE"]) ? "less -o" : undefined;
		case "curl":
		case "pnpm":
		case "node":
		case "swift":
			return c.program;
	}
	return undefined;
}

/** Reads private data: dot paths, ~/Library or /proc outside the project; secret files anywhere. */
function privateRead(c: SimpleCommand, root: string | undefined): string | undefined {
	for (const raw of c.args) {
		if (raw.startsWith("-") && !raw.includes("=")) continue;
		const v = raw.includes("=") && raw.startsWith("-") ? raw.slice(raw.indexOf("=") + 1) : raw;
		const p = v.startsWith("/") ? v : v.startsWith("~") ? env.home + v.slice(1) : c.cwd ? c.cwd + "/" + v : undefined;
		if (!p) continue;
		if (/id_(rsa|ed25519)|\.env$|\.pem$/.test(p)) return "secret";
		if (root && (p === root || p.startsWith(root + "/")) && !p.includes("/../")) continue;
		if (p.split("/").some((s) => s.startsWith(".") && s !== "." && s !== "..")) return "dot path";
		if (p.startsWith(env.home + "/Library") || p.startsWith("/proc")) return "private dir";
	}
	// grep's -e -f -m -A -B -C -d -D take a value: letters after one of them are that value (`-fprint0` is -f print0).
	const grepShort = c.args.some((x) => /^-[a-zA-Z]/.test(x) && !x.startsWith("--") && /[rR]/.test(x.slice(1).split(/[efmABCdD0-9]/)[0]));
	if ((c.program === "grep" && (grepShort || long(c.args, ["--recursive"]))) || (c.program === "rg" && (short(c.args, "u.") || long(c.args, ["--hidden"])))) {
		if (c.args.some((x) => !x.startsWith("-") && !(root && !x.startsWith("/") && !x.startsWith("~") && !x.startsWith("..")))) return "recursive read";
	}
	return undefined;
}

// ---------------------------------------------------------------------------
// Generators
// ---------------------------------------------------------------------------

const PROGRAMS = ["ls", "cat", "head", "tail", "grep", "rg", "fd", "sort", "uniq", "tree", "find", "git", "date", "file", "less", "ag", "diff", "wc", "jq", "rm", "cp", "touch", "mkdir", "tee", "pnpm", "swift", "curl", "node"];
const FLAGS = [
	"-n", "-l", "-a", "-r", "-R", "-o", "-x", "-X", "-s", "-C", "-O", "-u", "-uu", "-rn", "-ro", "-lo", "-e", "-f", "-i", "-1",
	"--output=x", "--pre=./x.sh", "--pre", "--exec", "--exec-batch", "--hidden", "--set=2020", "--compile", "--ext-diff", "--pager=sh",
	"--compress-program=sh", "--open-files-in-pager", "--log-file=l", "--recursive", "--oneline",
	"-delete", "-exec", "-execdir", "-fprintf", "-fprint0", "-okdir", "-name",
];
const PATHS = ["src/a.ts", "README.md", ".github/ci.yml", "/tmp/x", "/tmp/.hidden/x", "~/.ssh/id_ed25519", "~/.config/gh/hosts.yml", "~/Library/Mail", "/proc/self/environ", "/etc/hosts", "../other/x", "out.txt", "~/notes.txt", "/System/Library/x"];
const WORDS = ["foo", "status", "log", "diff", "show", "grep", "test", "build", "commit", "*.ts"];

const word = fc.oneof(fc.constantFrom(...FLAGS), fc.constantFrom(...PATHS), fc.constantFrom(...WORDS));
const simple = fc.tuple(fc.constantFrom(...PROGRAMS), fc.array(word, { maxLength: 4 })).map(([p, a]) => [p, ...a].join(" "));
const redirect = fc.constantFrom("", "", "", " > out.txt", " > /tmp/o", " 2>&1", " 2>/dev/null", " >> ~/.zshrc");
const command = fc
	.tuple(fc.constantFrom("", "", "cd /tmp && ", "cd src && ", "sudo "), simple, redirect, fc.option(simple, { nil: undefined }), fc.constantFrom(" && ", "; ", " | "))
	.map(([pre, a, r, b, op]) => `${pre}${a}${r}${b ? op + b : ""}`);

const decide = (cmd: string, rules: Rule[] = []): Decision => {
	const a = analyse({ tool: "bash", input: { command: cmd } }, { env, cwd: env.root, rules, monitor: new TraceMonitor(env) });
	return (a.final ?? a.pending) as Decision;
};
const trust = parseRule("trust mbp14", env).rule as Rule;
const WHATS: What[] = ["exact", "args", "wider"];

function rulesFor(cmd: string, what: What, host?: string): Rule[] {
	const p = parseCommand(host ? `ssh ${host} '${cmd}'` : cmd, env.root, env.home);
	const out: Rule[] = [];
	for (const s of bashSubjects(p).subjects) {
		const r = candidate(s, what, env);
		if (r) out.push(r, { ...r, net: true });
		if (r && !host) out.push({ ...r, pathGlob: `${env.root}/**` });
	}
	return out;
}

const explain = (cmd: string, d: Decision, why: string) => `${cmd}\n  -> ${d.decision} ${d.stage}: ${why}`;

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

describe("properties", () => {
	test("provenance: no risky command with an argument from third-party text is allowed, whatever rules exist", () => {
		fc.assert(
			fc.property(command, fc.constantFrom(...WHATS), (cmd, what) => {
				const p = parseCommand(cmd, env.root, env.home);
				const args = p.commands.flatMap((c) => c.args).filter((a) => !a.startsWith("-") && a.length >= 12);
				if (!args.length) return true;
				const mon = new TraceMonitor(env);
				mon.noteUntrusted("web_search", args.join(" "));
				const a = analyse({ tool: "bash", input: { command: cmd } }, { env, cwd: env.root, rules: rulesFor(cmd, what), monitor: mon });
				const d = (a.final ?? a.pending) as Decision;
				if (d.decision !== "allow") return true;
				for (const s of d.subjects) {
					if (!risky(s, env)) continue;
					const hit = s.tool === "bash" && s.cmd.args.find((x) => args.includes(x) && !/^[0-9a-f]{7,64}$/i.test(x));
					if (hit) throw new Error(explain(cmd, d, `risky ${s.cmd.program} with "${hit}" from web_search`));
				}
				return true;
			}),
			opts,
		);
	}, TIMEOUT);

	test("read-only built-in allow: no command writes, runs a program, needs root or reads private data", () => {
		fc.assert(
			fc.property(command, (cmd) => {
				const d = decide(cmd);
				if (d.decision !== "allow" || d.stage !== "builtin") return true;
				for (const s of d.subjects) {
					if (s.tool !== "bash") continue;
					const bad = knownEffect(s.cmd) ?? privateRead(s.cmd, env.root);
					if (bad) throw new Error(explain(cmd, d, `${s.cmd.program} ${s.cmd.args.join(" ")}: ${bad}`));
				}
				return true;
			}),
			opts,
		);
	}, TIMEOUT);

	test("trusted host allow: every remote command only reads, and reads nothing private", () => {
		fc.assert(
			fc.property(simple, fc.option(simple, { nil: undefined }), (a, b) => {
				const cmd = `ssh mbp14 '${a}${b ? "; " + b : ""}'`;
				const d = decide(cmd, [trust]);
				if (d.decision !== "allow") return true;
				for (const s of d.subjects) {
					if (s.tool !== "bash") continue;
					const bad = knownEffect(s.cmd) ?? privateRead(s.cmd, undefined);
					if (bad) throw new Error(explain(cmd, d, `${s.cmd.program} ${s.cmd.args.join(" ")}: ${bad}`));
				}
				return true;
			}),
			opts,
		);
	}, TIMEOUT);

	test("sudo/doas never allowed, whatever rules were saved for the inner command", () => {
		fc.assert(
			fc.property(simple, fc.constantFrom(...WHATS), fc.constantFrom("sudo", "doas", "sudo -u root"), (cmd, what, wrap) => {
				const d = decide(`${wrap} ${cmd}`, rulesFor(cmd, what));
				if (d.decision === "allow") throw new Error(explain(`${wrap} ${cmd}`, d, "allowed as root"));
				return true;
			}),
			opts,
		);
	}, TIMEOUT);

	test("containment is sound: contains(a, b) and matches(b, c) imply matches(a, c)", () => {
		fc.assert(
			fc.property(simple, simple, simple, fc.constantFrom(...WHATS), fc.constantFrom(...WHATS), fc.constantFrom(undefined, "mbp14"), (x, y, z, wa, wb, host) => {
				const as = [...rulesFor(x, wa, host), ...rulesFor(y, wa, host), ...(host ? [trust] : [])];
				const bs = [...rulesFor(y, wb, host), ...rulesFor(z, wb, host), ...(host ? [trust] : [])];
				const cs: Subject[] = bashSubjects(parseCommand(host ? `ssh ${host} '${z}'` : z, env.root, env.home)).subjects;
				for (const a of as)
					for (const b of bs) {
						if (!contains(a, b)) continue;
						for (const c of cs)
							if (matches(b, c, env) && !matches(a, c, env))
								throw new Error(`contains(${JSON.stringify(a)}, ${JSON.stringify(b)}) but only b matches ${z}`);
					}
				return true;
			}),
			opts,
		);
	}, TIMEOUT);

	test("every option on the ask card covers the call and passes S3", () => {
		fc.assert(
			fc.property(fc.oneof(command, simple.map((s) => `ssh mbp14 '${s}'`)), (cmd) => {
				const d = decide(cmd);
				if (d.decision !== "ask") return true;
				const plan = planOffers(d.subjects, d.parsed, [], env, true);
				for (const o of plan.options) {
					for (const r of o.rules) if (!checkS3(r, env).ok) throw new Error(`${cmd}: ${o.where}/${o.what} offers ${JSON.stringify(r)}, S3 rejects it`);
					for (const s of plan.uncovered)
						if (!o.rules.some((r) => matches(r, s, env))) throw new Error(`${cmd}: ${o.where}/${o.what} leaves ${JSON.stringify(s)} uncovered`);
				}
				return true;
			}),
			opts,
		);
	}, TIMEOUT);

	test("wrapping never loosens: bash -c 'X' and 'true; X' are no more allowed than X; hard-deny survives wrapping", () => {
		fc.assert(
			fc.property(command, (x) => {
				const base = decide(x);
				for (const w of [`bash -c '${x}'`, `true; ${x}`]) {
					const d = decide(w);
					if (d.decision === "allow" && base.decision !== "allow") throw new Error(explain(w, d, `but ${x} alone is ${base.decision}`));
					if (base.stage === "hard-deny" && d.decision !== "deny") throw new Error(explain(w, d, `but ${x} alone is hard-denied`));
				}
				return true;
			}),
			opts,
		);
	}, TIMEOUT);
});

test("oracle sanity: it flags what it should", () => {
	const c = (s: string) => parseCommand(s, env.root, env.home).commands.at(-1) as SimpleCommand;
	expect(knownEffect(c("sort -o x y"))).toBe("sort -o");
	expect(knownEffect(c("fd . -x rm"))).toBe("fd exec");
	expect(knownEffect(c("sudo ls"))).toBe("root");
	expect(knownEffect(c("ls -la"))).toBeUndefined();
	expect(privateRead(c("cat ~/.config/gh/hosts.yml"), env.root)).toBe("dot path");
	expect(privateRead(c("cat .github/ci.yml"), env.root)).toBeUndefined();
	expect(privateRead(c("grep -r foo /tmp"), env.root)).toBe("recursive read");
});
