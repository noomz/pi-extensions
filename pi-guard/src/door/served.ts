/**
 * SPEC-boundary V34 (T23, D5): a command a door serves. On Seatbelt with doors ready, outsideReason skips it, so the
 * call routes box and the command reaches the host only through its door. Linux, doors off, /guard off and a session
 * whose box is off pass no doors and keep the f432068 route. P2.2: ssh and git by their bare name (a program called by
 * absolute path skips the shim and meets the box's walls, so it keeps its route); never git pull, clone or submodule
 * (Open question 21: they keep the f432068 route); never scp or rsync (owner decision 2026-12-20: they keep aeb7e07's
 * host-card route, and a local copy runs in the box). P2.3: herdr by its bare name, every herdrKind (read, screen, act):
 * each call asks at its plain door, and herdr's hostOnly/herdrKind route stays for Linux, doors off and box off. P2.4
 * (Codex review #7): a program the session linked at a socket card's door per call, by its bare name.
 */
import { gitArgs } from "../effects.ts";
import type { SimpleCommand } from "../parse.ts";
import { builtinDoorFamily } from "./families.ts";

const GIT_LEGACY = new Set(["pull", "clone", "submodule"]);

export function doorServed(c: SimpleCommand, doors: ReadonlySet<string> | undefined): boolean {
	if (!doors?.has(c.program)) return false;
	if (c.program === "git") {
		if (c.argv0 !== c.program) return false;
		const sub = gitArgs(c)[0];
		return sub === undefined || !GIT_LEGACY.has(sub);
	}
	if (c.program === "ssh") return c.argv0 === c.program;
	// P2.3 (Open question 19): herdr by its bare name reaches the host only through its plain door (its shim).
	if (c.program === "herdr") return c.argv0 === c.program;
	if (c.program === "ps" || c.program === "pgrep") return true;
	// Codex P2.4 #7: a program given a link at a socket card's door per call, by its bare name only (its link catches it);
	// never another built-in door program (scp, rsync keep aeb7e07's host card, owner decision 2026-12-20).
	return builtinDoorFamily(c.program) === undefined && c.argv0 === c.program;
}
