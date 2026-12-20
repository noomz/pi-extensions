/**
 * SPEC-boundary I.door (T23, Open question 5): programs refused as door programs, by name, whatever the argv. A door
 * runs a program on the host, outside the box: a shell, an interpreter, a wrapper, a launcher, a multiplexer or a build
 * tool would run whatever it is told next, so the card would not show what runs. The lists refuse only and stay
 * incomplete; the card is the last check.
 */
import path from "node:path";
import { PROJECT_CODE } from "../box/boxable.ts";
import { EXEC_DENIED } from "../box/seatbelt.ts";
import { INTERPRETERS, PLAIN_WRAPPERS, SHELLS } from "../parse.ts";

/** Programs with a built-in door of their own (P2.2): refusing them by name would refuse them at that door too. */
export const BUILTIN_DOOR_PROGRAMS: ReadonlySet<string> = new Set(["git", "ssh", "scp", "rsync", "sftp"]);
/** Review P2.3 #4: other names of a built-in door program (macOS ships rsync as openrsync). */
const BUILTIN_ALIASES: Readonly<Record<string, string>> = { openrsync: "rsync" };

const OTHERS = [
	// Wrappers and launchers.
	"env", "sudo", "doas", "xargs", "find", "open", "launchctl", "script", "watch", "screen", "tmux", "sandbox-exec",
	// pi-guard's own and pi.
	"pi", "guard-door",
	// Build tools and runners: they run the project's code.
	"make", "cmake", "ninja", "cargo", "go", "npm", "npx", "pnpm", "yarn", "bunx", "uv", "uvx", "pip", "pipx", "poetry",
	"gradle", "mvn", "xcodebuild", "swift", "just", "rake", "bazel", "pnpx", "twine", "vsce",
	// Review F7: macOS exec wrappers, a keychain reader, user switchers.
	"arch", "caffeinate", "xcrun", "taskpolicy", "security", "su", "login",
	// Languages under another name: awk, expect and tcl, sqlite3's .shell, lua.
	"awk", "gawk", "nawk", "expect", "tclsh", "wish", "sqlite3", "lua",
	// Editors and pagers run commands (:!, !).
	"vi", "vim", "nvim", "emacs", "nano", "less", "more", "man",
	// Signals outside the box: the box may only signal its own sandbox.
	"kill", "pkill", "killall",
];

export const REFUSED_DOOR: ReadonlySet<string> = new Set([
	...SHELLS,
	...INTERPRETERS,
	...PLAIN_WRAPPERS,
	...OTHERS,
	// Programs the box may not exec at all.
	...EXEC_DENIED.map((p) => path.basename(p)),
	// Programs that run the project's code, less the ones with a built-in door.
	...[...PROJECT_CODE].filter((p) => !BUILTIN_DOOR_PROGRAMS.has(p)),
]);

/** Versioned names count as their family: python3.12, pip3, node22, ruby3.3, git-2.47. */
export const family = (name: string) => name.replace(/[-_]?[\d.]+$/, "");

/**
 * Review P2.3 #4: the built-in door program a name belongs to, in any case and version (git2, ssh2, rsync3, git-2.47,
 * openrsync), or undefined. sftp is one too (refused at the door like scp). No other names are added: the refused lists
 * stay incomplete and the plain card is the last check.
 */
export function builtinDoorFamily(name: string): string | undefined {
	const n = name.toLowerCase();
	for (const x of [n, family(n)]) {
		const b = BUILTIN_ALIASES[x] ?? x;
		if (BUILTIN_DOOR_PROGRAMS.has(b)) return b;
	}
	return undefined;
}

/** Review 2, finding 3: by name in any case (APFS opens BASH as bash; the Framework's Python is python). */
export function refusedDoorProgram(name: string): boolean {
	const n = name.toLowerCase();
	return REFUSED_DOOR.has(n) || REFUSED_DOOR.has(family(n));
}
