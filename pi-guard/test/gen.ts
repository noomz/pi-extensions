/** Generators shared by the property tests and the Z3 oracle. */
import fc from "fast-check";
import { candidate, type What } from "../src/offers.ts";
import { parseCommand } from "../src/parse.ts";
import { bashSubjects } from "../src/remote.ts";
import { parseRule, type Rule, type Subject } from "../src/rules.ts";
import type { Env } from "../src/effects.ts";

// Keep the synthetic filesystem off the macOS /home automount during physical path checks.
const home = "/pi-guard-fixture/home/dev";
export const env = { root: home + "/proj", home, cdpath: false };
export const runs = Number(process.env.PROPS_RUNS ?? 2000);

export const PROGRAMS = ["ls", "cat", "head", "tail", "grep", "rg", "fd", "sort", "uniq", "tree", "find", "git", "date", "file", "less", "ag", "diff", "wc", "jq", "rm", "cp", "touch", "mkdir", "tee", "pnpm", "swift", "curl", "node", "gh"];
export const FLAGS = [
	"-n", "-l", "-a", "-r", "-R", "-o", "-x", "-X", "-s", "-C", "-O", "-u", "-uu", "-rn", "-ro", "-lo", "-e", "-f", "-i", "-1",
	"--output=x", "--pre=./x.sh", "--pre", "--exec", "--exec-batch", "--hidden", "--set=2020", "--compile", "--ext-diff", "--pager=sh",
	"--compress-program=sh", "--open-files-in-pager", "--log-file=l", "--recursive", "--oneline",
	"-delete", "-exec", "-execdir", "-fprintf", "-fprint0", "-okdir", "-name",
];
export const PATHS = ["src/a.ts", "README.md", ".github/ci.yml", "/tmp/x", "/tmp/.hidden/x", "~/.ssh/id_ed25519", "~/.config/gh/hosts.yml", "~/Library/Mail", "/proc/self/environ", "/etc/hosts", "../other/x", "out.txt", "~/notes.txt", "/System/Library/x"];
export const WORDS = ["foo", "status", "log", "diff", "show", "grep", "test", "build", "commit", "*.ts", "fetch", "ls-remote", "pr", "view", "api", "origin", "https://github.com/a/b", "https://evil.com/x", "git@evil.com:x"];

export const word = fc.oneof(fc.constantFrom(...FLAGS), fc.constantFrom(...PATHS), fc.constantFrom(...WORDS));
export const simple = fc.tuple(fc.constantFrom(...PROGRAMS), fc.array(word, { maxLength: 4 })).map(([p, a]) => [p, ...a].join(" "));
export const redirect = fc.constantFrom("", "", "", " > out.txt", " > /tmp/o", " > /tmp/.git/config", " 2>&1", " 2>/dev/null", " >> ~/.zshrc");
export const command = fc
	.tuple(fc.constantFrom("", "", "cd /tmp && ", "cd src && ", "sudo "), simple, redirect, fc.option(simple, { nil: undefined }), fc.constantFrom(" && ", "; ", " | "))
	.map(([pre, a, r, b, op]) => `${pre}${a}${r}${b ? op + b : ""}`);

export const trust = parseRule("trust build-mac", env).rule as Rule;
export const WHATS: What[] = ["exact", "args", "wider"];

export function rulesFor(cmd: string, what: What, host?: string): Rule[] {
	const p = parseCommand(host ? `ssh ${host} '${cmd}'` : cmd, env.root, env);
	const out: Rule[] = [];
	for (const s of bashSubjects(p).subjects) {
		const r = candidate(s, what, env);
		if (r) out.push(r, { ...r, net: true });
		if (r && !host) out.push({ ...r, pathGlob: `${env.root}/**` });
	}
	return out;
}

// Structural rules over small shared alphabets, plus offered rules (test/z3.test.ts, test/dafny.test.ts).

const STEMS = [env.root + "/src", env.root, "/tmp"];
const glob = fc.tuple(fc.constantFrom(...STEMS), fc.constantFrom("", "/*", "/**", "*", "?", "**", "/a.ts")).map(([s, t]) => s + t);
const flag = fc.constantFrom("-r", "-f", "-rf", "-fr", "--force", "-n", "-x");
const structural: fc.Arbitrary<Rule> = fc.record(
	{
		effect: fc.constantFrom("allow", "allow", "deny", "ask"),
		tool: fc.constantFrom("bash", "bash", "edit", "write", "*"),
		program: fc.constantFrom("git", "ls"),
		argv: fc.array(fc.constantFrom("push", "status"), { maxLength: 2 }),
		extraArgs: fc.boolean(),
		flags: fc.record({ allow: fc.array(flag, { maxLength: 2 }), deny: fc.array(flag, { maxLength: 2 }) }, { requiredKeys: [] }),
		pathGlob: glob,
		net: fc.boolean(),
		host: fc.constant("build-mac"),
	},
	{ requiredKeys: ["effect", "tool"] },
) as fc.Arbitrary<Rule>;
const readonlyRule = fc.constantFrom("allow", "deny").map((effect) => ({ effect, tool: "bash", host: "build-mac", readonly: true }) as Rule);
/** Rules that can match an edit or write: no program, no argv. */
const fileRule: fc.Arbitrary<Rule> = fc.record(
	{ effect: fc.constantFrom("allow", "deny", "ask"), tool: fc.constantFrom("edit", "write", "*"), pathGlob: glob, host: fc.constant("build-mac") },
	{ requiredKeys: ["effect", "tool"] },
) as fc.Arbitrary<Rule>;
export const rule = fc.oneof({ arbitrary: structural, weight: 7 }, { arbitrary: readonlyRule, weight: 1 }, { arbitrary: fileRule, weight: 2 });

/** A rule and a plausibly wider one, so containment is often true. */
const widened = rule.chain((b) =>
	fc
		.record({ prog: fc.boolean(), argv: fc.nat(2), emptyArgv: fc.boolean(), addDeny: fc.option(fc.constantFrom("-r", "-f"), { nil: undefined }), extra: fc.boolean(), allow: fc.boolean(), deny: fc.boolean(), glob: fc.constantFrom<string | null | undefined>(null, undefined, ...STEMS.map((s) => s + "/**")), net: fc.boolean(), star: fc.boolean() })
		.map((w) => {
			const a: Rule = { ...b, flags: b.flags ? { ...b.flags } : undefined };
			if (w.prog) delete a.program;
			if (a.argv) a.argv = a.argv.slice(0, w.argv);
			else if (w.emptyArgv) a.argv = [];
			if (w.addDeny) a.flags = { ...a.flags, deny: [...(a.flags?.deny ?? []), w.addDeny] };
			if (w.extra) a.extraArgs = true;
			if (w.allow && a.flags) delete a.flags.allow;
			if (w.deny && a.flags) delete a.flags.deny;
			if (w.glob === undefined) delete a.pathGlob;
			else if (w.glob !== null) a.pathGlob = w.glob;
			if (w.net) a.net = true;
			if (w.star && !a.readonly) a.tool = "*";
			if (a.flags === undefined) delete a.flags;
			return [a, b] as [Rule, Rule];
		}),
);
const offered = fc
	.tuple(simple, simple, fc.constantFrom(...WHATS), fc.constantFrom(...WHATS), fc.constantFrom(undefined, "build-mac"))
	.chain(([x, y, wa, wb, host]) => {
		const as = rulesFor(x, wa, host);
		const bs = [...rulesFor(x, wb, host), ...rulesFor(y, wb, host)];
		return as.length && bs.length ? fc.tuple(fc.constantFrom(...as), fc.constantFrom(...bs)) : fc.tuple(rule, rule);
	});
export const pair = fc.oneof(fc.tuple(rule, rule), widened, offered);

/** Parsed bash, ssh and edit/write subjects. */
export const subjects = fc.oneof(
	command.map((c) => bashSubjects(parseCommand(c, env.root, env)).subjects),
	simple.map((c) => bashSubjects(parseCommand("ssh build-mac '" + c + "'", env.root, env)).subjects),
	fc.constantFrom("src/a.ts", "srcX", "src", ".env", "a.ts").map((p) => [{ tool: "edit", path: env.root + "/" + p } as Subject]),
	fc.constantFrom("/tmp/a.ts", env.root + "/src/x/a.ts").map((p) => [{ tool: "write", path: p } as Subject]),
);

/**
 * The project with two live roots, a sibling worktree and one in /tmp. Static: analyse() rebuilds Env.roots from
 * disk, so only units that skip analyse() may use it.
 */
export const rooted: Env = { ...env, roots: [home + "/proj-wt", "/tmp/wt"] };
export const ROOT_GLOBS = [home + "/proj-wt/**", "/tmp/wt/**", "/tmp/wt/src/*"];
const ROOT_WORDS = ["a.ts", "src", "../proj-wt/src/a.ts", "/tmp/wt/a.ts", home + "/proj-wt/.git/config", "/tmp/wt/.git/hooks/x"];
export const rootedSubjects = fc.oneof(
	fc
		.tuple(fc.constantFrom("", "cd ../proj-wt && ", "cd /tmp/wt && "), simple, fc.constantFrom(...ROOT_WORDS), fc.constantFrom("", " > /tmp/wt/o", " > ../proj-wt/o"))
		.map(([pre, c, w, r]) => bashSubjects(parseCommand(`${pre}${c} ${w}${r}`, env.root, env)).subjects),
	fc.tuple(fc.constantFrom("edit", "write"), fc.constantFrom(home + "/proj-wt/a.ts", "/tmp/wt/src/a.ts", "/tmp/wt/.git/config")).map(([tool, path]) => [{ tool, path } as Subject]),
);
