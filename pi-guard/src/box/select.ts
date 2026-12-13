import os from "node:os";
import path from "node:path";
import { createBwrapBackend } from "./bwrap.ts";
import { createSeatbeltBackend } from "./seatbelt.ts";
import type { BoxBackend } from "./types.ts";

/** The backend for this OS, writing its per-run files under home's pi-guard box dir; undefined when the OS has none or its tools are missing. */
export function pickBackend(platform: NodeJS.Platform = process.platform, home = os.homedir()): BoxBackend | undefined {
	const dir = path.join(home, ".pi", "agent", "pi-guard", "box");
	const backend = platform === "darwin" ? createSeatbeltBackend({ profileDir: dir }) : platform === "linux" ? createBwrapBackend({ workDir: dir }) : undefined;
	return backend?.available() ? backend : undefined;
}
