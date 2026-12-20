/** SPEC-boundary I.door (T23): the built-in door programs and their names (no imports: src/box/boxable.ts reaches this through served.ts). */

/** Programs with a built-in door of their own (P2.2): refusing them by name would refuse them at that door too. */
export const BUILTIN_DOOR_PROGRAMS: ReadonlySet<string> = new Set(["git", "ssh", "scp", "rsync", "sftp"]);
/** Review P2.3 #4: other names of a built-in door program (macOS ships rsync as openrsync). */
const BUILTIN_ALIASES: Readonly<Record<string, string>> = { openrsync: "rsync" };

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
