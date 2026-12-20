/**
 * SPEC-boundary V34 (T23, D5): a command a door serves. On Seatbelt with doors ready, outsideReason skips it, so the
 * call routes box and the command reaches the host only through its door. Linux, doors off, /guard off and a session
 * whose box is off pass no doors and keep the f432068 route.
 */
import type { SimpleCommand } from "../parse.ts";

export function doorServed(c: SimpleCommand, doors: ReadonlySet<string> | undefined): boolean {
	return !!doors?.has(c.program);
}
