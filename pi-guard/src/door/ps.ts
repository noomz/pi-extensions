/**
 * SPEC-boundary I.door (T23): the process-list helper. ps is setuid and pgrep needs sysmond, so neither runs in the
 * box. The helper runs one fixed command on the host, whatever the call's args, and the call's args only filter or shape
 * its rows here. Its output shows other programs' arguments: the card says so.
 */
export const HELPER_ARGV: readonly string[] = ["/bin/ps", "-axww", "-o", "pid=,ppid=,pgid=,user=,stat=,etime=,command="];

export interface PsRow {
	pid: number;
	ppid: number;
	pgid: number;
	user: string;
	stat: string;
	etime: string;
	command: string;
}

export interface HelperOut {
	out: string;
	err: string;
	code: number;
}

/** The fixed command, the same for every call. */
export const helperCommand = (): string[] => [...HELPER_ARGV];

export function parseRows(stdout: string): PsRow[] {
	const rows: PsRow[] = [];
	for (const line of stdout.split("\n")) {
		const m = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s(.*)$/.exec(line);
		if (m) rows.push({ pid: +m[1], ppid: +m[2], pgid: +m[3], user: m[4], stat: m[5], etime: m[6], command: m[7].trim() });
	}
	return rows;
}

const nameOf = (command: string) => {
	const first = command.split(/\s+/)[0] ?? "";
	return first.slice(first.lastIndexOf("/") + 1);
};

/** pgrep over the rows: -f, -l, -x, -i, -u <user> and one pattern. A signal (pkill's -<sig>) is not the helper's. */
export function pgrepFilter(args: readonly string[], rows: readonly PsRow[]): HelperOut {
	let full = false, long = false, exact = false, icase = false;
	let user: string | undefined;
	let pattern: string | undefined;
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a === "--") {
			pattern = args[i + 1];
			if (args.length > i + 2) return { out: "", err: "pgrep: one pattern only (pi-guard's process-list helper)\n", code: 2 };
			break;
		}
		if (a.startsWith("-") && a.length > 1) {
			if (/^-(\d+|[A-Z]+|SIG\w+)$/.test(a)) return { out: "", err: `pgrep: ${a}: pi-guard's process-list helper sends no signals\n`, code: 2 };
			for (const ch of a.slice(1)) {
				if (ch === "f") full = true;
				else if (ch === "l") long = true;
				else if (ch === "x") exact = true;
				else if (ch === "i") icase = true;
				else if (ch === "u") {
					user = args[++i];
					if (user === undefined) return { out: "", err: "pgrep: -u needs a user\n", code: 2 };
				} else return { out: "", err: `pgrep: -${ch} is not supported by pi-guard's process-list helper (supported: -f -l -x -i -u)\n`, code: 2 };
			}
			continue;
		}
		if (pattern !== undefined) return { out: "", err: "pgrep: one pattern only (pi-guard's process-list helper)\n", code: 2 };
		pattern = a;
	}
	if (pattern === undefined && user === undefined) return { out: "", err: "usage: pgrep [-filx] [-u user] pattern\n", code: 2 };
	let re: RegExp | undefined;
	try {
		re = pattern === undefined ? undefined : new RegExp(exact ? `^(?:${pattern})$` : pattern, icase ? "i" : "");
	} catch {
		return { out: "", err: `pgrep: bad pattern: ${pattern}\n`, code: 2 };
	}
	const hits = rows.filter((r) => (user === undefined || r.user === user) && (!re || re.test(full ? r.command : nameOf(r.command))));
	const out = hits.map((r) => (long ? `${r.pid} ${full ? r.command : nameOf(r.command)}` : String(r.pid))).join("\n");
	return { out: out ? `${out}\n` : "", err: "", code: hits.length ? 0 : 1 };
}

type Col = "pid" | "ppid" | "pgid" | "user" | "stat" | "etime" | "command" | "comm";
const COLS: Record<string, Col> = { pid: "pid", ppid: "ppid", pgid: "pgid", user: "user", uid: "user", stat: "stat", state: "stat", etime: "etime", command: "command", args: "command", comm: "comm", ucomm: "comm" };
const HEAD: Record<Col, string> = { pid: "PID", ppid: "PPID", pgid: "PGID", user: "USER", stat: "STAT", etime: "ELAPSED", command: "COMMAND", comm: "COMM" };
const cell = (r: PsRow, c: Col) => (c === "comm" ? nameOf(r.command) : String(r[c]));

function table(rows: readonly PsRow[], cols: Col[], header: boolean): string {
	const lines = rows.map((r) => cols.map((c) => cell(r, c)));
	if (header) lines.unshift(cols.map((c) => HEAD[c]));
	const width = cols.map((_, i) => Math.max(...lines.map((l) => l[i].length)));
	return lines.map((l) => l.map((v, i) => (i === l.length - 1 ? v : v.padEnd(width[i]))).join(" ").trimEnd()).join("\n") + (lines.length ? "\n" : "");
}

/**
 * ps over the rows: -p <pids>, -o <cols> (over the helper's columns), the aux and -ef shapes and -e/-A/ax (every row
 * is listed anyway). Anything else: the fixed table, and one stderr line saying which args were not applied.
 */
export function psView(args: readonly string[], rows: readonly PsRow[]): HelperOut {
	let cols: Col[] = ["pid", "user", "stat", "etime", "command"];
	let pids: Set<number> | undefined;
	let header = true;
	const ignored: string[] = [];
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a === "aux" || a === "-aux" || a === "auxww" || a === "auxw") cols = ["user", "pid", "stat", "etime", "command"];
		else if (a === "-ef" || a === "-efww" || a === "-few") cols = ["user", "pid", "ppid", "etime", "command"];
		else if (/^-?(e|A|ax|axww|axw|ww|w)$/.test(a)) continue;
		else if (a === "-p" || a.startsWith("-p")) {
			const v = a === "-p" ? args[++i] : a.slice(2);
			const ids = (v ?? "").split(/[,\s]+/).filter(Boolean).map(Number);
			if (!ids.length || ids.some((n) => !Number.isInteger(n))) return { out: "", err: `ps: bad pid list: ${v ?? ""}\n`, code: 1 };
			pids = new Set([...(pids ?? []), ...ids]);
		} else if (a === "-o" || a.startsWith("-o")) {
			const v = a === "-o" ? args[++i] : a.slice(2);
			const names = (v ?? "").split(",").map((s) => s.trim());
			header = !names.every((n) => n.endsWith("="));
			const mapped = names.map((n) => COLS[n.replace(/=.*$/, "").toLowerCase()]);
			if (!names.length || mapped.some((c) => c === undefined)) return { out: "", err: `ps: -o ${v ?? ""}: pi-guard's process-list helper has pid, ppid, pgid, user, stat, etime, command, comm\n`, code: 1 };
			cols = mapped as Col[];
		} else ignored.push(a);
	}
	const shown = pids ? rows.filter((r) => pids?.has(r.pid)) : rows;
	const err = ignored.length ? `pi-guard: ps ran as a fixed process list; not applied: ${ignored.join(" ")}\n` : "";
	return { out: table(shown, cols, header), err, code: pids && !shown.length ? 1 : 0 };
}

/** The helper's answer for a ps or pgrep call, from the fixed command's output; self: the helper's own pid, left out. */
export function helperView(program: "ps" | "pgrep", args: readonly string[], stdout: string, self?: number): HelperOut {
	const rows = parseRows(stdout).filter((r) => r.pid !== self);
	return program === "pgrep" ? pgrepFilter(args, rows) : psView(args, rows);
}
