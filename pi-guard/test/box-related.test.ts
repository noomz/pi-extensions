import { describe, expect, test } from "bun:test";
import { relatedKeys } from "../src/box/related.ts";
import { parseCommand } from "../src/parse.ts";
import type { Denial, Wall } from "../src/box/types.ts";

const cmds = (s: string) => parseCommand(s, "/w", { home: "/h", cdpath: false }).commands;
const roots = ["/w"];
const tart = (path: string, op = "file-write*"): Denial => ({ process: "tart", pid: 1, op, path, time: 10 });

describe("relatedKeys (feedback F2, F4)", () => {
	test("a write wall keys every unit of the call", () => {
		const k = relatedKeys([{ kind: "path", path: "/w/d/.github", op: "write" }], cmds("mkdir -p d/.github; git status"), [], 0, 20, roots);
		expect(k.units).toEqual(relatedKeys([{ kind: "network" }], cmds("mkdir -p d/.github; git status"), [], 0, 20, roots).units);
		expect(k.units.length).toBe(2);
		expect(k.programs).toEqual([]);
	});
	test("hidden-file read walls key nothing", () => {
		expect(relatedKeys([{ kind: "path", path: "/w/key.pem", op: "read" }], cmds("cat key.pem"), [], 0, 20, roots)).toEqual({ units: [], programs: [] });
	});
	test("a program the log saw refused a connect or a write outside the roots is keyed; one inside a root is not", () => {
		const c = cmds("tart get vm; grep x f");
		expect(relatedKeys([{ kind: "other", text: "t" }], c, [tart("/h/.tart/vms/vm")], 0, 20, roots).programs).toEqual(["tart"]);
		expect(relatedKeys([{ kind: "network" }], c, [tart("/h/.config/x.sock", "network-outbound")], 0, 20, roots).programs).toEqual(["tart"]);
		expect(relatedKeys([{ kind: "other", text: "t" }], c, [tart("/w/Makefile")], 0, 20, roots).programs).toEqual([]);
		expect(relatedKeys([{ kind: "other", text: "t" }], c, [tart("/h/.tart/vms/vm"), { ...tart("/dev/dtracehelper"), process: "grep" }], 0, 20, roots).programs).toEqual(["tart"]);
	});
	test("a record outside the run's window, or by a program the call does not run, is not keyed", () => {
		const c = cmds("tart get vm");
		expect(relatedKeys([{ kind: "network" }], c, [{ ...tart("/h/x"), time: 99 }], 0, 20, roots).programs).toEqual([]);
		expect(relatedKeys([{ kind: "network" }], c, [{ ...tart("/h/x"), process: "herdr" }], 0, 20, roots).programs).toEqual([]);
	});
	test("a unit with an expanding heredoc has no unit key; a literal one keys its body", () => {
		expect(relatedKeys([{ kind: "network" }], cmds("python3 - <<PY\nprint($HOME)\nPY"), [], 0, 20, roots).units).toEqual([]);
		const a = relatedKeys([{ kind: "network" }], cmds("python3 - <<'PY'\nprint(1)\nPY"), [], 0, 20, roots).units;
		const b = relatedKeys([{ kind: "network" }], cmds("python3 - <<'PY'\nprint(2)\nPY"), [], 0, 20, roots).units;
		expect(a.length).toBe(1);
		expect(a).not.toEqual(b);
	});
	test("shells and interpreters are never keyed by program", () => {
		const c = cmds("bash a.sh; python3 b.py; node c.js");
		const d = ["bash", "python3.12", "node"].map((p): Denial => ({ ...tart("/h/x"), process: p }));
		expect(relatedKeys([{ kind: "network" }], c, d, 0, 20, roots).programs).toEqual([]);
	});
	test("a setuid exec wall keys its program", () => {
		const w: Wall = { kind: "other", text: "exec /bin/ps: setuid programs cannot run in the sandbox", by: "ps" };
		expect(relatedKeys([w], cmds("ps -ax"), [], 0, 20, roots).programs).toEqual(["ps"]);
	});
});
