/** Generators shared by the property tests and the Z3 oracle. */
import fc from "fast-check";
import { candidate, type What } from "../src/offers.ts";
import { parseCommand } from "../src/parse.ts";
import { bashSubjects } from "../src/remote.ts";
import { parseRule, type Rule } from "../src/rules.ts";

export const env = { root: "/home/dev/proj", home: "/home/dev" };
export const runs = Number(process.env.PROPS_RUNS ?? 2000);

export const PROGRAMS = ["ls", "cat", "head", "tail", "grep", "rg", "fd", "sort", "uniq", "tree", "find", "git", "date", "file", "less", "ag", "diff", "wc", "jq", "rm", "cp", "touch", "mkdir", "tee", "pnpm", "swift", "curl", "node"];
export const FLAGS = [
	"-n", "-l", "-a", "-r", "-R", "-o", "-x", "-X", "-s", "-C", "-O", "-u", "-uu", "-rn", "-ro", "-lo", "-e", "-f", "-i", "-1",
	"--output=x", "--pre=./x.sh", "--pre", "--exec", "--exec-batch", "--hidden", "--set=2020", "--compile", "--ext-diff", "--pager=sh",
	"--compress-program=sh", "--open-files-in-pager", "--log-file=l", "--recursive", "--oneline",
	"-delete", "-exec", "-execdir", "-fprintf", "-fprint0", "-okdir", "-name",
];
export const PATHS = ["src/a.ts", "README.md", ".github/ci.yml", "/tmp/x", "/tmp/.hidden/x", "~/.ssh/id_ed25519", "~/.config/gh/hosts.yml", "~/Library/Mail", "/proc/self/environ", "/etc/hosts", "../other/x", "out.txt", "~/notes.txt", "/System/Library/x"];
export const WORDS = ["foo", "status", "log", "diff", "show", "grep", "test", "build", "commit", "*.ts"];

export const word = fc.oneof(fc.constantFrom(...FLAGS), fc.constantFrom(...PATHS), fc.constantFrom(...WORDS));
export const simple = fc.tuple(fc.constantFrom(...PROGRAMS), fc.array(word, { maxLength: 4 })).map(([p, a]) => [p, ...a].join(" "));
export const redirect = fc.constantFrom("", "", "", " > out.txt", " > /tmp/o", " 2>&1", " 2>/dev/null", " >> ~/.zshrc");
export const command = fc
	.tuple(fc.constantFrom("", "", "cd /tmp && ", "cd src && ", "sudo "), simple, redirect, fc.option(simple, { nil: undefined }), fc.constantFrom(" && ", "; ", " | "))
	.map(([pre, a, r, b, op]) => `${pre}${a}${r}${b ? op + b : ""}`);

export const trust = parseRule("trust mbp14", env).rule as Rule;
export const WHATS: What[] = ["exact", "args", "wider"];

export function rulesFor(cmd: string, what: What, host?: string): Rule[] {
	const p = parseCommand(host ? `ssh ${host} '${cmd}'` : cmd, env.root, env.home);
	const out: Rule[] = [];
	for (const s of bashSubjects(p).subjects) {
		const r = candidate(s, what, env);
		if (r) out.push(r, { ...r, net: true });
		if (r && !host) out.push({ ...r, pathGlob: `${env.root}/**` });
	}
	return out;
}
