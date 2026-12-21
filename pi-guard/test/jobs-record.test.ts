/**
 * Review C1 H2, H3 (SPEC-boundary I.job, D9): a job record is trusted only when every path it names is the one pi-guard
 * derives from DOOR_HOME and a checked name; a record that names any other path is not a record (kept, never stopped).
 */
import { describe, expect, test } from "bun:test";
import path from "node:path";
import { checkJobRecord, type JobRecord, namedPlaces } from "../src/box/jobs.ts";
import { doorPlaces, jobMarkerOf, markerOf, session8 } from "../src/door/places.ts";

const home = "/private/tmp/pgjr-h";
const boxDir = path.join(home, ".pi/agent/pi-guard/box");
const own = doorPlaces({ home }, "sess-me", "0000000a");
const sid = "sess-old";
const name = `${session8(sid)}-0000000b`;
const np = namedPlaces(own, name)!;
const job = (runId: string, at = np) => ({ id: "j1", kind: "box" as const, runId, command: "sleep 9 &", startedAt: "t", marker: markerOf(at, runId), control: own.control, procs: [], walkFile: path.join(boxDir, `${runId}.walk`) });
const good = (): JobRecord => ({ session: sid, name, owner: { pid: 4242, start: "1.000001" }, markers: np.markers, control: own.control, sessionMarkers: [np.sessionMarker], jobs: [job("t1-0000aaaa")], at: "t" });
const check = (r: unknown, n = name) => checkJobRecord(r, n, own, boxDir);

describe("Review C1 H2/H3: job records name only derived paths", () => {
	test("namedPlaces: from DOOR_HOME and a checked name only", () => {
		expect(np.record).toBe(path.join(path.dirname(own.socket), `${name}.jobs`));
		expect(np.owner).toBe(path.join(path.dirname(own.socket), `${name}.owner`));
		expect(np.markers).toBe(path.join(path.dirname(own.markers), name));
		expect(np.sessionMarker).toBe(jobMarkerOf({ markers: np.markers }));
		for (const bad of ["..", "../x", "abc", "0123456789", `${name}/..`, ""]) expect(namedPlaces(own, bad)).toBeUndefined();
	});

	test("a record with derived paths is one", () => {
		expect(check(good())).toMatchObject({ name, jobs: [{ runId: "t1-0000aaaa" }] });
	});

	test("the file's name, the session's prefix and the control must match", () => {
		expect(check(good(), `${session8(sid)}-0000000c`)).toBeUndefined();
		expect(check({ ...good(), session: "other" })).toBeUndefined();
		expect(check({ ...good(), control: "/tmp/x" })).toBeUndefined();
		expect(check({ ...good(), markers: "/tmp" })).toBeUndefined();
	});

	test("a session marker of another session (another prefix), or any other path, makes it no record", () => {
		const other = namedPlaces(own, `${session8("live-other")}-0000000d`)!;
		expect(check({ ...good(), sessionMarkers: [np.sessionMarker, other.sessionMarker] })).toBeUndefined();
		expect(check({ ...good(), sessionMarkers: ["/tmp/probe"] })).toBeUndefined();
		// An earlier start of the same session (a reload it adopted) shares the prefix: allowed.
		const prev = namedPlaces(own, `${session8(sid)}-0000000e`)!;
		expect(check({ ...good(), sessionMarkers: [np.sessionMarker, prev.sessionMarker] })).toBeDefined();
	});

	test("a job's marker, walk, control and run id must be the derived ones (H3: never an rm or close of another path)", () => {
		const j = job("t1-0000aaaa");
		const other = namedPlaces(own, `${session8("live-other")}-0000000d`)!;
		for (const bad of [
			{ ...j, marker: "/tmp/x/probe" },
			{ ...j, marker: markerOf(other, j.runId) },
			{ ...j, walkFile: "/etc/hosts" },
			{ ...j, walkFile: path.join(boxDir, "other.walk") },
			{ ...j, control: "/tmp/c" },
			{ ...j, runId: "../x", marker: path.join(np.markers, "../x", "probe"), walkFile: path.join(boxDir, "../x.walk") },
		])
			expect(check({ ...good(), jobs: [bad] })).toBeUndefined();
		expect(check({ ...good(), jobs: [{ ...j, procs: [{ pid: "1" }] }] })).toBeUndefined();
	});

	test("not an object, or a partial one: undefined", () => {
		for (const bad of [null, 1, "x", [], { ...good(), jobs: "x" }, { ...good(), owner: { pid: "1", start: "x" } }]) expect(check(bad)).toBeUndefined();
	});
});
