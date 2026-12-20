/**
 * SPEC-boundary I.door (T23 P2.2, D8): how host git runs at its door. The config check, the repo identity and the run use
 * the same flags and environment, so what the checks read is what git consumes (review P2.2 F1, F2, F3; owner decision
 * 2026-12-20 "Allowlists + no scp/rsync"): no system config, a guard-owned empty global config, a guard-owned empty hooks
 * folder, fsmonitor off, ext:: never, no submodule recursion, and no credential helper, askpass or signing program but
 * the guard's own. Both guard files live under the door home, which the box never writes (NEVER_WRITTEN).
 */
import fs from "node:fs";
import path from "node:path";

/** The guard-owned empty hooks folder and global config under the door home; made (and the config emptied) on use. */
export function gitHostFiles(doorHome: string): { hooks: string; global: string } {
	const dir = path.join(doorHome, "git");
	const hooks = path.join(dir, "hooks");
	const global = path.join(dir, "config");
	fs.mkdirSync(hooks, { recursive: true, mode: 0o700 });
	for (const e of fs.readdirSync(hooks)) fs.rmSync(path.join(hooks, e), { recursive: true, force: true });
	fs.writeFileSync(global, "", { mode: 0o600 });
	return { hooks, global };
}

/** Program-naming config host git may otherwise take from a file: each pinned on the command line, which outranks files. */
const NO_PROGRAM = "/usr/bin/false";

/** The -c flags host git runs with at its door, before the call's own arguments (command-line config beats every file). */
export function gitHostArgs(doorHome: string): string[] {
	const { hooks } = gitHostFiles(doorHome);
	const pins = [
		`core.hooksPath=${hooks}`,
		"core.fsmonitor=false",
		"protocol.ext.allow=never",
		"credential.helper=",
		"core.askPass=",
		`gpg.program=${NO_PROGRAM}`,
		`gpg.ssh.program=${NO_PROGRAM}`,
		`gpg.x509.program=${NO_PROGRAM}`,
		"fetch.recurseSubmodules=false",
		"push.recurseSubmodules=no",
		"submodule.recurse=false",
	];
	return pins.flatMap((p) => ["-c", p]);
}

/** The environment host git runs with at its door: the door's allowlist (D8), no system config, the guard's global one. */
export function gitHostEnv(base: Record<string, string>, doorHome: string): Record<string, string> {
	const { global } = gitHostFiles(doorHome);
	return { ...base, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: global, GIT_TERMINAL_PROMPT: "0" };
}

/**
 * Review P2.2 F1 (owner decision: an allowlist): the config keys host git may take from a file. Under gitHostEnv the only
 * files are the repo's own (and its worktree's), which the box can write, so every key from a file must be one of these.
 * None names a program, a hook, a filter, an include or a URL rewrite.
 */
const KEY_OK = [
	/^core\.(repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|precomposeunicode|symlinks)$/,
	/^remote\..+\.(url|pushurl|fetch|push|tagopt|prune|prunetags|mirror|skipdefaultupdate|skipfetchall)$/,
	/^branch\..+\.(remote|merge|rebase|pushremote|description)$/,
	/^submodule\..+\.(url|active)$/,
	/^user\.(name|email)$/,
	/^extensions\.(objectformat|worktreeconfig)$/,
];
export function gitKeyAllowed(key: string): boolean {
	const k = key.toLowerCase();
	return KEY_OK.some((r) => r.test(k));
}
