import { afterAll } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "guard-git-config-"));
export const globalGitConfig = path.join(dir, "global");
fs.writeFileSync(globalGitConfig, "");
const { GIT_CONFIG_GLOBAL, GIT_CONFIG_NOSYSTEM } = process.env;
process.env.GIT_CONFIG_GLOBAL = globalGitConfig;
process.env.GIT_CONFIG_NOSYSTEM = "1";

afterAll(() => {
	if (GIT_CONFIG_GLOBAL === undefined) delete process.env.GIT_CONFIG_GLOBAL;
	else process.env.GIT_CONFIG_GLOBAL = GIT_CONFIG_GLOBAL;
	if (GIT_CONFIG_NOSYSTEM === undefined) delete process.env.GIT_CONFIG_NOSYSTEM;
	else process.env.GIT_CONFIG_NOSYSTEM = GIT_CONFIG_NOSYSTEM;
	fs.rmSync(dir, { recursive: true, force: true });
});
