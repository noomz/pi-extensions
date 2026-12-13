/**
 * A classic-BPF seccomp filter for the bwrap box, built by hand so pi-guard needs no libseccomp (spec §14).
 * It kills a process that calls in through a foreign ABI, makes socket(AF_UNIX, …) fail with EPERM (socketpair stays
 * allowed for pipes between children), and refuses io_uring_setup, as Codex does. bwrap reads it from a file descriptor.
 */

/** AUDIT_ARCH_* values from linux/audit.h. */
export const AUDIT_ARCH = { x64: 0xc000003e, arm64: 0xc00000b7 } as const;
/** SECCOMP_RET_* values from linux/seccomp.h. */
export const SECCOMP_RET = { KILL_PROCESS: 0x80000000, ERRNO: 0x00050000, ALLOW: 0x7fff0000 } as const;

/** Syscall numbers per arch (asm/unistd.h). io_uring_setup is 425 on both. */
const SYSCALLS = {
	x64: { socket: 41, io_uring_setup: 425 },
	arm64: { socket: 198, io_uring_setup: 425 },
} as const;

const AF_UNIX = 1;
const EPERM = 1;
/** x86_64 x32 ABI calls set this bit in the syscall number; without a check they bypass the number compares. */
const X32_SYSCALL_BIT = 0x40000000;

// BPF opcodes (linux/bpf_common.h).
const LD_W_ABS = 0x00 | 0x00 | 0x20;
const JMP_JEQ_K = 0x05 | 0x10 | 0x00;
const JMP_JGE_K = 0x05 | 0x30 | 0x00;
const RET_K = 0x06 | 0x00;

// struct seccomp_data offsets: nr, arch, instruction_pointer, args[6]. args[0]'s low 32 bits on little-endian.
const OFF_NR = 0;
const OFF_ARCH = 4;
const OFF_ARG0_LO = 16;

type Insn = { code: number; k: number; jt?: string; jf?: string } | { label: string };

/** Lays out instructions, resolving jump labels to forward offsets. */
function assemble(prog: Insn[]): Buffer {
	const insns = prog.filter((i): i is Exclude<Insn, { label: string }> => !("label" in i));
	const at = new Map<string, number>();
	let n = 0;
	for (const i of prog) if ("label" in i) at.set(i.label, n);
	else n++;
	const out = Buffer.alloc(insns.length * 8);
	insns.forEach((ins, pc) => {
		const off = (label?: string) => {
			if (label === undefined) return 0;
			const to = at.get(label);
			if (to === undefined || to <= pc || to - pc - 1 > 255) throw new Error(`seccomp: bad jump to ${label}`);
			return to - pc - 1;
		};
		out.writeUInt16LE(ins.code, pc * 8);
		out[pc * 8 + 2] = off(ins.jt);
		out[pc * 8 + 3] = off(ins.jf);
		out.writeUInt32LE(ins.k >>> 0, pc * 8 + 4);
	});
	return out;
}

/** The filter for arch (process.arch names), or undefined when pi-guard has no syscall table for it. */
export function seccompFilter(arch: string = process.arch): Buffer | undefined {
	if (arch !== "x64" && arch !== "arm64") return undefined;
	const nr = SYSCALLS[arch];
	return assemble([
		{ code: LD_W_ABS, k: OFF_ARCH },
		{ code: JMP_JEQ_K, k: AUDIT_ARCH[arch], jt: "native", jf: "kill" },
		{ label: "native" },
		{ code: LD_W_ABS, k: OFF_NR },
		...(arch === "x64" ? [{ code: JMP_JGE_K, k: X32_SYSCALL_BIT, jt: "eperm", jf: "nr" }, { label: "nr" }] : []),
		{ code: JMP_JEQ_K, k: nr.socket, jt: "socket", jf: "uring" },
		{ label: "uring" },
		{ code: JMP_JEQ_K, k: nr.io_uring_setup, jt: "eperm", jf: "allow" },
		{ label: "socket" },
		// The kernel reads the domain as an int, so only the low 32 bits count.
		{ code: LD_W_ABS, k: OFF_ARG0_LO },
		{ code: JMP_JEQ_K, k: AF_UNIX, jt: "eperm", jf: "allow" },
		{ label: "allow" },
		{ code: RET_K, k: SECCOMP_RET.ALLOW },
		{ label: "eperm" },
		{ code: RET_K, k: SECCOMP_RET.ERRNO | EPERM },
		{ label: "kill" },
		{ code: RET_K, k: SECCOMP_RET.KILL_PROCESS },
	]);
}
