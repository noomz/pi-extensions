/**
 * SPEC-boundary I.door (T23, Open question 5): programs refused as door programs, by name, whatever the argv. A door
 * runs a program on the host, outside the box: a shell, an interpreter, a wrapper, a launcher, a multiplexer or a build
 * tool would run whatever it is told next, so the card would not show what runs. The lists refuse only and stay
 * incomplete; the card is the last check.
 */
import { INTERPRETERS, PLAIN_WRAPPERS, SHELLS } from "../parse.ts";

const OTHERS = [
	// Wrappers and launchers.
	"env", "sudo", "doas", "xargs", "find", "open", "launchctl", "script", "watch", "screen", "tmux", "sandbox-exec",
	// pi-guard's own and pi.
	"pi", "guard-door",
	// Build tools and runners: they run the project's code.
	"make", "cmake", "ninja", "cargo", "go", "npm", "npx", "pnpm", "yarn", "bunx", "uv", "uvx", "pip", "pipx", "poetry",
	"gradle", "mvn", "xcodebuild", "swift", "just", "rake", "bazel",
];

export const REFUSED_DOOR: ReadonlySet<string> = new Set([...SHELLS, ...INTERPRETERS, ...PLAIN_WRAPPERS, ...OTHERS]);

/** Versioned names count as their family: python3.12, pip3, node22, ruby3.3. */
const family = (name: string) => name.replace(/[\d.]+$/, "");

export function refusedDoorProgram(name: string): boolean {
	return REFUSED_DOOR.has(name) || REFUSED_DOOR.has(family(name));
}
