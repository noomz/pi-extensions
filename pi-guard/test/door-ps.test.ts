/** T23 P2.1 Task 3: the fixed process-list helper (SPEC-boundary I.door). */
import { describe, expect, test } from "bun:test";
import { HELPER_ARGV, helperCommand, helperView, parseRows, pgrepFilter, psView } from "../src/door/ps.ts";

const STDOUT = [
	"    1     0     1 root     Ss   10-01:02:03 /sbin/launchd",
	"  501     1   501 noomz    S       01:02:03 /opt/homebrew/bin/tart run vm1 --no-graphics",
	"  502   501   501 noomz    S          00:05 /usr/bin/ssh admin@vm1",
	"  777     1   777 noomz    R          00:00 /bin/ps -axww -o pid=,ppid=,pgid=,user=,stat=,etime=,command=",
	"  900     1   900 _www     S       01:00:00 /usr/sbin/httpd -D FOREGROUND",
].join("\n");
const rows = parseRows(STDOUT);

describe("the helper's command", () => {
	test("is the same fixed argv whatever the call's args", () => {
		expect(helperCommand()).toEqual(["/bin/ps", "-axww", "-o", "pid=,ppid=,pgid=,user=,stat=,etime=,command="]);
		expect(helperCommand()).toEqual([...HELPER_ARGV]);
		const a = helperCommand();
		a.push("x");
		expect(helperCommand()).toEqual([...HELPER_ARGV]);
	});
	test("rows parse, commands with spaces kept; the helper's own row is left out", async () => {
		expect(rows.length).toBe(5);
		expect(rows[1]).toEqual({ pid: 501, ppid: 1, pgid: 501, user: "noomz", stat: "S", etime: "01:02:03", command: "/opt/homebrew/bin/tart run vm1 --no-graphics" });
		expect((await helperView("ps", [], STDOUT, 777)).out).not.toContain("/bin/ps -axww");
	});
});

describe("pgrepFilter", () => {
	test("a plain pattern matches the process name; -f the whole command; -l prints the name or command", async () => {
		expect(await pgrepFilter(["tart"], rows)).toEqual({ out: "501\n", err: "", code: 0 });
		expect((await pgrepFilter(["vm1"], rows)).code).toBe(1);
		expect((await pgrepFilter(["-f", "vm1"], rows)).out).toBe("501\n502\n");
		expect((await pgrepFilter(["-l", "tart"], rows)).out).toBe("501 tart\n");
		expect((await pgrepFilter(["-lf", "ssh"], rows)).out).toBe("502 /usr/bin/ssh admin@vm1\n");
	});
	test("-x exact, -i case, -u user", async () => {
		expect((await pgrepFilter(["-x", "tar"], rows)).code).toBe(1);
		expect((await pgrepFilter(["-x", "tart"], rows)).out).toBe("501\n");
		expect((await pgrepFilter(["-i", "TART"], rows)).out).toBe("501\n");
		expect((await pgrepFilter(["-u", "_www", "httpd"], rows)).out).toBe("900\n");
		expect((await pgrepFilter(["-u", "noomz", "httpd"], rows)).code).toBe(1);
	});
	test("pkill-style signals and unknown flags are refused", async () => {
		for (const a of ["-9", "-KILL", "-SIGTERM", "-HUP"]) expect([a, (await pgrepFilter([a, "tart"], rows)).code]).toEqual([a, 2]);
		expect((await pgrepFilter(["-n", "tart"], rows)).err).toContain("not supported");
		expect((await pgrepFilter([], rows)).code).toBe(2);
	});
});

describe("review 2, finding 10: the pgrep pattern runs out of pi's loop", () => {
	test("(a+)+$ against rows of long runs of a's answers in well under a second; ERE as pgrep reads it; a bad pattern is exit 2", async () => {
		// JSC gives up on one such row after about 300 ms (with a wrong "no match"); a box can start many such processes.
		const evil = parseRows(Array.from({ length: 8 }, (_, i) => `  60${i}     1   600 noomz    S          00:01 /bin/${"a".repeat(29)}!`).join("\n"));
		const t = performance.now();
		const r = await pgrepFilter(["-f", "(a+)+$"], evil);
		expect(performance.now() - t).toBeLessThan(1000);
		expect(r.code).toBe(1);
		expect((await pgrepFilter(["-f", "tart (run|stop) vm[0-9]+"], rows)).out).toBe("501\n");
		expect((await pgrepFilter(["["], rows)).code).toBe(2);
	}, 15_000);
});

describe("psView", () => {
	test("-p picks rows; -o picks columns from the fixed ones; = drops the header", () => {
		expect(psView(["-p", "501"], rows).out.split("\n")[1]).toContain("tart run vm1");
		expect(psView(["-p", "501,502", "-o", "pid=,comm="], rows).out).toBe("501 tart\n502 ssh\n");
		expect(psView(["-p", "999"], rows).code).toBe(1);
		expect(psView(["-o", "rss"], rows).code).toBe(1);
	});
	test("aux and -ef shapes", () => {
		expect(psView(["aux"], rows).out.split("\n")[0]).toMatch(/^USER\s+PID\s+STAT/);
		expect(psView(["-ef"], rows).out.split("\n")[0]).toMatch(/^USER\s+PID\s+PPID/);
	});
	test("other args: the fixed table and one stderr line naming what was not applied", () => {
		const r = psView(["-M", "-t", "ttys001"], rows);
		expect(r.out.split("\n").length).toBe(rows.length + 2);
		expect(r.err).toBe("pi-guard: ps ran as a fixed process list; not applied: -M -t ttys001\n");
	});
});
