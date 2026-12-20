/**
 * Review P2.2 F20: an independent model of a built-in door call for the props and Z3 checks, written from OpenSSH's
 * and git's own option rules, never from src/door/builtin.ts: the ssh destination and whether -l, -p or -i retarget it,
 * the remote script, whether the call pushes (git push, or a push or publish in an ssh remote script), and whether an
 * scp or rsync names another machine.
 */

/** OpenSSH ssh(1): the option letters that take an argument. */
const SSH_ARG = new Set("BbcDEeFIiJLlmOoPpQRSWw");

export interface DoorOracle {
	program: string;
	/** ssh: the destination word. */
	dest?: string;
	/** ssh: -l, -p or -i (another account, port or key than the destination names). */
	retarget: boolean;
	/** ssh: the remote command words, joined. */
	script: string;
	push: boolean;
	/** scp or rsync with an operand on another machine. */
	remoteCopy: boolean;
}

function ssh(args: readonly string[]): Pick<DoorOracle, "dest" | "retarget" | "script"> {
	let retarget = false;
	let i = 0;
	for (; i < args.length; i++) {
		const a = args[i];
		if (a === "--") {
			i++;
			break;
		}
		if (!a.startsWith("-") || a === "-") break;
		for (let j = 1; j < a.length; j++) {
			if ("lpi".includes(a[j])) retarget = true;
			if (SSH_ARG.has(a[j])) {
				if (j + 1 === a.length) i++;
				break;
			}
		}
	}
	return { ...(args[i] !== undefined ? { dest: args[i] } : {}), retarget, script: args.slice(i + 1).join(" ") };
}

/** git(1): the subcommand after the global options (-C and -c take an argument). */
export function gitSubcommand(args: readonly string[]): string | undefined {
	for (let i = 0; i < args.length; i++) {
		if (args[i] === "-C" || args[i] === "-c") i++;
		else if (!args[i].startsWith("-")) return args[i];
	}
	return undefined;
}

const remoteOperand = (a: string) => /^(rsync|scp|sftp):\/\//i.test(a) || (!a.startsWith("/") && /^[^/]*:/.test(a));

export function oracle(argv: readonly string[]): DoorOracle {
	const [program = "", ...args] = argv;
	if (program === "ssh") {
		const s = ssh(args);
		return { program, ...s, push: /\bgit\b[^;&|]*\bpush\b|\bnpm\s+publish\b/.test(s.script), remoteCopy: false };
	}
	if (program === "git") return { program, retarget: false, script: "", push: gitSubcommand(args) === "push", remoteCopy: false };
	return { program, retarget: false, script: "", push: false, remoteCopy: args.some((a) => !a.startsWith("-") && remoteOperand(a)) };
}
