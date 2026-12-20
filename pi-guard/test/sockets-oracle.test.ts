/**
 * Codex P2.4 review #11 (SPEC-boundary V20, I.door): the socket proofs (Decide.SocketAskOf, SocketAllowed, Z3 SOCKET_SMT)
 * take doorOnly as a free boolean, so they hold only as far as socketDoorOnly classifies endpoints rightly. This file is
 * that classification's check, against a table written from the spec and each program's own docs, not from
 * src/box/sockets.ts: every family below is door only at the card, the replay and the profile, under generated spellings
 * (case, trailing names), links into the family's folder, and environment values.
 */
import { afterAll, describe, expect, test } from "bun:test";
import fc from "fast-check";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { replayableSocket, socketAllows, socketAsk, socketDoorOnly, socketKey } from "../src/box/sockets.ts";
import type { DenialRecord } from "../src/box/types.ts";
import type { Env } from "../src/effects.ts";

const runs = Number(process.env.PROPS_RUNS ?? 300);
const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "sock-oracle-")));
afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
const home = path.join(top, "home");
const proj = path.join(home, "proj");
fs.mkdirSync(proj, { recursive: true });
const env: Env = { root: proj, home, cdpath: false, scratch: [] };
const uid = process.getuid?.() ?? 0;
const T = (...p: string[]) => path.join(top, ...p);

/** One forbidden family: the folder (or exact path) its sockets live in, and the pi environment that names it. */
interface Family {
	name: string;
	/** Paths of this family for a socket file name n. */
	paths: (n: string) => string[];
	penv: NodeJS.ProcessEnv;
	/** A folder a link may point into (for the link variant). */
	dir?: string;
}
const FAMILIES: Family[] = [
	{ name: "herdr config folder", paths: (n) => [path.join(home, ".config/herdr", n), path.join(home, ".config/herdr/sessions/s1", n)], penv: {}, dir: path.join(home, ".config/herdr") },
	{ name: "herdr XDG config folder", paths: (n) => [T("xdg", "herdr", n)], penv: { XDG_CONFIG_HOME: T("xdg") }, dir: T("xdg", "herdr") },
	{ name: "herdr socket by name", paths: () => [T("any", "herdr.sock"), T("any", "herdr-client.sock")], penv: {} },
	{ name: "herdr HERDR_SOCKET_PATH and its client", paths: () => [T("hs", "api"), T("hs", "api-client.sock")], penv: { HERDR_SOCKET_PATH: T("hs", "api") } },
	{ name: "herdr HERDR_CLIENT_SOCKET_PATH", paths: () => [T("hc", "c.sock")], penv: { HERDR_CLIENT_SOCKET_PATH: T("hc", "c.sock") } },
	{ name: "docker, colima, orbstack", paths: (n) => [path.join(home, ".docker/run", n), path.join(home, ".colima/default", n), path.join(home, ".orbstack/run", n), "/var/run/docker.sock"], penv: {}, dir: path.join(home, ".docker") },
	{ name: "ssh agent folder", paths: (n) => [T("agent", n)], penv: { SSH_AUTH_SOCK: T("agent", "agent.1") }, dir: T("agent") },
	{ name: "IPC folders", paths: (n) => [path.join("/var/run", n), T("xrd", n)], penv: { XDG_RUNTIME_DIR: T("xrd") }, dir: T("xrd") },
	{ name: "tmux default and TMUX_TMPDIR", paths: (n) => [`/private/tmp/tmux-${uid}/${n}`, T("ttd", `tmux-${uid}`, n)], penv: { TMUX_TMPDIR: T("ttd") } },
	{ name: "tmux $TMUX socket", paths: () => [T("tx", "w")], penv: { TMUX: `${T("tx", "w")},9,0` } },
	{ name: "kitty $KITTY_LISTEN_ON and its instances", paths: () => [T("kt", "k-12"), T("kt", "k-99"), T("kt", "k")], penv: { KITTY_LISTEN_ON: `unix:${T("kt", "k-12")}` } },
	{ name: "wezterm folder", paths: (n) => [T("wz", "wezterm", n)], penv: { WEZTERM_UNIX_SOCKET: T("wz", "wezterm", "gui-sock-1") }, dir: T("wz", "wezterm") },
	{ name: "screen", paths: (n) => [T("sd", n), T("elsewhere", "77.pts.h")], penv: { STY: "77.pts.h", SCREENDIR: T("sd") }, dir: T("sd") },
	{ name: "pi-guard's door and markers", paths: (n) => [path.join(home, ".local/state/pi-guard/s", n), path.join(home, ".local/state/pi-guard-run", n)], penv: {}, dir: path.join(home, ".local/state/pi-guard") },
];

const rec = (target: string): DenialRecord => ({ op: "network-outbound", target, attributed: true, process: "nc" }) as DenialRecord;
const everywhere = (p: string, penv: NodeJS.ProcessEnv) => {
	const ask = socketAsk(rec(p), env, penv);
	return { doorOnly: socketDoorOnly(p, env, penv) !== undefined, noSession: !!ask && "kind" in ask && !ask.session, noReplay: !replayableSocket({ key: socketKey(p), path: p }, env, penv), noAllow: socketAllows([p], env, penv).length === 0 };
};
const ALL = { doorOnly: true, noSession: true, noReplay: true, noAllow: true };
const NONE = { doorOnly: false, noSession: false, noReplay: false, noAllow: false };

const sockName = fc.stringMatching(/^[a-z][a-z0-9-]{0,8}\.sock$/);
let linkN = 0;

describe("forbidden socket families (independent table): door only at every enforcement point", () => {
	test("each family, under generated names and case spellings", () => {
		fc.assert(
			fc.property(fc.constantFrom(...FAMILIES), sockName, fc.boolean(), (f, n, upper) => {
				for (const p0 of f.paths(n)) {
					// APFS opens a name in any case: the folded spelling of a home-relative family is the same folder.
					const p = upper && process.platform === "darwin" && p0.startsWith(home + "/") ? home + p0.slice(home.length).toUpperCase() : p0;
					expect([f.name, p, everywhere(p, f.penv)]).toEqual([f.name, p, ALL]);
				}
			}),
			{ numRuns: runs },
		);
	});
	test("a link in the project folder that points into a family's folder", () => {
		for (const f of FAMILIES.filter((x) => x.dir)) {
			fs.mkdirSync(f.dir as string, { recursive: true });
			const link = path.join(proj, `l${linkN++}`);
			fs.symlinkSync(f.dir as string, link);
			const p = path.join(link, "x.sock");
			expect([f.name, p, everywhere(p, f.penv)]).toEqual([f.name, p, ALL]);
		}
	});
	test("environment values: any absolute folder named by TMUX, KITTY_LISTEN_ON, HERDR_SOCKET_PATH or SSH_AUTH_SOCK", () => {
		fc.assert(
			fc.property(fc.stringMatching(/^[a-z]{1,6}$/), fc.stringMatching(/^[a-z]{1,6}$/), (d, n) => {
				const s = T("gen", d, n);
				for (const [penv, p] of [
					[{ TMUX: `${s},1,0` }, s],
					[{ KITTY_LISTEN_ON: `unix:${s}-5` }, `${s}-6`],
					[{ HERDR_SOCKET_PATH: s }, `${s}-client.sock`],
					[{ SSH_AUTH_SOCK: path.join(s, "a") }, path.join(s, "b")],
				] as [NodeJS.ProcessEnv, string][])
					expect([penv, p, everywhere(p, penv)]).toEqual([penv, p, ALL]);
			}),
			{ numRuns: runs },
		);
	});
	test("not vacuous: a plain socket in the project or under /tmp keeps its session offer, replay and allow", () => {
		fc.assert(
			fc.property(sockName, (n) => {
				for (const p of [path.join(proj, n), T("plain", n)]) expect([p, everywhere(p, {})]).toEqual([p, NONE]);
			}),
			{ numRuns: runs },
		);
	});
});
