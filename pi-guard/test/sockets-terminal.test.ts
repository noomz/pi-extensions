/** T23 P2.4 review (Gemini P2.3 brief, Codex P2.4 #1): sockets of the terminal that hosts pi, from pi's environment, are door only (SPEC-boundary I.door, V20). */
import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { replayableSocket, socketAllows, socketAsk, socketDoorOnly, socketKey } from "../src/box/sockets.ts";
import type { DenialRecord } from "../src/box/types.ts";
import type { Env } from "../src/effects.ts";
import { buildSocketCard } from "../src/ui.ts";

const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "sock-term-")));
afterAll(() => fs.rmSync(top, { recursive: true, force: true }));
const home = path.join(top, "home");
fs.mkdirSync(path.join(home, "proj"), { recursive: true });
const env: Env = { root: path.join(home, "proj"), home, cdpath: false, scratch: [] };
const t = (...p: string[]) => path.join(top, ...p);
const rec = (target: string): DenialRecord => ({ op: "network-outbound", target, attributed: true, process: "nc" }) as DenialRecord;

/** Every enforcement point: the card offers no session answer, a replay is refused, a profile never carries it. */
function doorOnlyEverywhere(p: string, penv: NodeJS.ProcessEnv): [string, boolean, boolean, boolean, boolean] {
	const ask = socketAsk(rec(p), env, penv);
	const card = !!ask && "kind" in ask && ask.session === false;
	return [p, socketDoorOnly(p, env, penv) !== undefined, card, !replayableSocket({ key: socketKey(p), path: p }, env, penv), socketAllows([p], env, penv).length === 0];
}

describe("terminal sockets found from pi's environment are door only at the card, the replay and the profile", () => {
	const cases: [string, NodeJS.ProcessEnv, string[]][] = [
		["tmux $TMUX (custom -S socket)", { TMUX: `${t("ts", "work")},4242,0` }, [t("ts", "work")]],
		["kitty $KITTY_LISTEN_ON with its pid, and another kitty on the same base", { KITTY_LISTEN_ON: `unix:${t("k", "kitty")}-123` }, [t("k", "kitty-123"), t("k", "kitty-999"), t("k", "kitty")]],
		["kitty $KITTY_LISTEN_ON without a pid", { KITTY_LISTEN_ON: `unix:${t("k2", "mykitty")}` }, [t("k2", "mykitty")]],
		["wezterm $WEZTERM_UNIX_SOCKET and its other instances", { WEZTERM_UNIX_SOCKET: t("w", "wezterm", "gui-sock-77") }, [t("w", "wezterm", "gui-sock-77"), t("w", "wezterm", "gui-sock-78"), t("w", "wezterm", "sock")]],
		["alacritty $ALACRITTY_SOCKET and other instances", { ALACRITTY_SOCKET: t("a", "Alacritty-x-11.sock") }, [t("a", "Alacritty-x-11.sock"), t("a", "Alacritty-x-12.sock")]],
		["nvim $NVIM", { NVIM: t("n", "nvim.555.0") }, [t("n", "nvim.555.0")]],
		["screen $STY in $SCREENDIR", { STY: "4321.ttys003.mac", SCREENDIR: t("scr") }, [t("scr", "4321.ttys003.mac"), t("scr", "999.other")]],
		["screen $STY anywhere by its name", { STY: "4321.ttys003.mac" }, [t("var", "S-me", "4321.ttys003.mac")]],
		["herdr $HERDR_CLIENT_SOCKET_PATH", { HERDR_CLIENT_SOCKET_PATH: t("h", "legacy-client.sock") }, [t("h", "legacy-client.sock")]],
		["herdr API socket without .sock and its client socket", { HERDR_SOCKET_PATH: t("h2", "custom-api") }, [t("h2", "custom-api"), t("h2", "custom-api-client.sock")]],
		["zellij (set in pi's env): its socket folder", { ZELLIJ: "0", TMPDIR: t("zt") }, [t("zt", `zellij-${process.getuid?.() ?? 0}`, "0.40.0", "sess")]],
	];
	for (const [name, penv, paths] of cases)
		test(name, () => {
			for (const p of paths) expect(doorOnlyEverywhere(p, penv)).toEqual([p, true, true, true, true]);
		});
	test("Codex P2.4 #8: a path the profile cannot name gets no session offer, no replay and no allow, at every point alike", () => {
		const TAB = String.fromCharCode(9);
		const BS = String.fromCharCode(92);
		for (const p of [t("q", 'a"b.sock'), t("q", `a${TAB}b.sock`), t("q", `a${BS}b.sock`), t("q", `a${String.fromCodePoint(0x202e)}b.sock`)]) expect(doorOnlyEverywhere(p, {})).toEqual([p, true, true, true, true]);
	});
	test("Codex P2.4 #8: the socket card shows a tab and a typed backslash-t differently, and escapes direction controls", () => {
		const TAB = String.fromCharCode(9);
		const BS = String.fromCharCode(92);
		const a = buildSocketCard({ path: t("q", `a${TAB}b.sock`), session: false }, "x");
		const b = buildSocketCard({ path: t("q", `a${BS}tb.sock`), session: false }, "x");
		expect(a.title).not.toBe(b.title);
		expect(a.lines.join(" ")).not.toBe(b.lines.join(" "));
		const c = buildSocketCard({ path: t("q", `a${String.fromCodePoint(0x202e)}b.sock`), session: false }, "x");
		expect(c.title.includes(String.fromCodePoint(0x202e))).toBe(false);
	});
	test("an unrelated socket keeps its session offer; an env value that names no socket path adds nothing", () => {
		const penv = { TMUX: `${t("ts", "work")},1,0`, KITTY_LISTEN_ON: "fd:3", STY: "", NVIM: "relative" };
		const p = t("other", "app.sock");
		expect(doorOnlyEverywhere(p, penv)).toEqual([p, false, false, false, false]);
		expect(socketDoorOnly(t("ts", "work2"), env, penv)).toBeUndefined();
		expect(socketDoorOnly(t("k", "kitty-1"), env, { KITTY_LISTEN_ON: `unix:${t("k", "kitty")}` })).toBeUndefined();
	});
});
