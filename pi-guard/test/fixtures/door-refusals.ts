/**
 * T24 P3.2 (Task 10, review G1): the plain-door refusals of test/door-verdict.test.ts (relative path argument, service
 * start, guard path) and test/door-plain.test.ts (shell, interpreter, box-writable program, budget), plus the programs a
 * door job never takes (helper, built-in doors), as one table. Each case names programs by the HOST map below.
 */
import path from "node:path";

export const REFUSAL_HOST: Record<string, string> = {
	bash: "/bin/bash",
	python3: "/usr/bin/python3",
	ls: "/bin/ls",
	launchctl: "/bin/launchctl",
	pgrep: "/usr/bin/pgrep",
	ps: "/bin/ps",
	git: "/usr/bin/git",
	ssh: "/usr/bin/ssh",
	tart: "/opt/homebrew/bin/tart",
	TART: "/opt/homebrew/bin/tart",
};

export interface RefusalCase {
	what: string;
	argv: string[];
	/** The plain door refuses it too (false: the helper, which the plain door serves and a door job never does). */
	plainRefuses: boolean;
}

/** root: the session folder (holds an executable "tool"); home: the session's home. */
export const doorRefusals = (root: string, home: string): RefusalCase[] => [
	{ what: "shell", argv: ["bash", "-c", "echo hi"], plainRefuses: true },
	{ what: "interpreter", argv: ["python3", "/x.py"], plainRefuses: true },
	{ what: "box-writable program", argv: [path.join(root, "tool")], plainRefuses: true },
	{ what: "relative path argument", argv: ["ls", "./x"], plainRefuses: true },
	{ what: "service start", argv: ["launchctl", "load", "/Library/x.plist"], plainRefuses: true },
	{ what: "guard path argument", argv: ["ls", path.join(home, ".pi", "agent", "pi-guard.json")], plainRefuses: true },
	{ what: "over budget", argv: ["ls", ...Array.from({ length: 400 }, (_, i) => `/a${i}`)], plainRefuses: true },
	{ what: "built-in door git", argv: ["git", "status"], plainRefuses: true },
	{ what: "built-in door ssh", argv: ["ssh", "host", "ls"], plainRefuses: true },
	{ what: "helper pgrep", argv: ["pgrep", "tart"], plainRefuses: false },
];
