import { createHash, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { isCodeBearingPath } from "./code-bearing.ts";
import { configuredHidden, hiddenEntries, neverWrittenEntries, personOnly, SECRET_FILE } from "./box/policy.ts";
import { type Env, foldName, inProject, isSecretPath, offLimitsRoot, physical, within } from "./effects.ts";

export interface TrustedDir {
	path: string;
}

export function folderScope(dir: TrustedDir): string {
	return `Allow local edit and write in ${dir.path} and its subfolders, across all projects and sessions until revoked. Protected paths still ask or block.`;
}

const protectedDirs = [
	".config", ".config/autostart", ".config/systemd/user", ".config/gcloud", ".config/gh",
	"Library", "Library/LaunchAgents", "Library/Keychains", ".ssh", ".aws", ".gnupg", ".kube", ".docker",
	".pi/agent", ".local/share/applications", ".local/share/systemd/user",
];

export function folderTrustRefusal(env: Env): string | undefined {
	const entry = env.pathDirs?.find((dir) => !path.isAbsolute(dir));
	if (entry !== undefined) return `Folder trust refused because PATH contains a relative or empty entry ${JSON.stringify(entry)}.`;
	return undefined;
}

function forbidden(spelled: string, real: string, env: Env): boolean {
	if (offLimitsRoot(real, env) || [spelled, real].some((p) => p.split("/").some((part) => part.startsWith(".")))) return true;
	return overlapsProtectedDir(spelled, real, env);
}

function overlapsProtectedDir(spelled: string, real: string, env: Env): boolean {
	// SPEC-boundary I.never: every NEVER_WRITTEN entry is a protected dir too, spelled and real (cached, folded).
	const ps = [spelled, real].map(foldName);
	if (neverWrittenEntries(env).some((e) => ps.some((p) => within(p, e) || within(e, p)))) return true;
	// Gemini review G11: a folder holding a hidden, credential or configured-hidden target (~/.cargo/credentials.toml linked
	// into ~/dotfiles) is no folder to trust either.
	if ([...hiddenEntries(env), ...configuredHidden(env).map(foldName)].some((e) => ps.some((p) => within(p, e) || within(e, p)))) return true;
	const dirs = [...protectedDirs.map((d) => path.join(env.home, d)), ...(env.pathDirs ?? [])];
	if (env.gnupgHome) dirs.push(path.isAbsolute(env.gnupgHome) ? env.gnupgHome : `${env.root}/${env.gnupgHome}`);
	if (env.xdgConfigHome && path.isAbsolute(env.xdgConfigHome)) dirs.push(`${env.xdgConfigHome}/autostart`);
	return dirs.some((entry) => {
		const d = path.isAbsolute(entry) ? entry : path.resolve(env.root, entry);
		const target = physical(d);
		return within(spelled, d) || within(d, spelled) || (target !== null && (within(real, target) || within(target, real)));
	});
}

/** Resolve the folder once for display. Grant and load must independently obtain this same canonical path. */
function inspectFolder(p: string, env: Env): TrustedDir | string {
	const refusal = folderTrustRefusal(env);
	if (refusal) return refusal;
	if (!path.isAbsolute(p) || unsafeDisplay(p)) return "Unsafe directory path.";
	const real = physical(p);
	if (real === null) return "Cannot resolve the directory.";
	if (unsafeDisplay(real) || forbidden(p, real, env)) return "Path overlaps a protected location.";
	if (!fs.statSync(real, { throwIfNoEntry: false })?.isDirectory()) return "Directory is missing or is no longer a directory.";
	return { path: real };
}

export function trustedDir(p: string, env: Env): TrustedDir | undefined {
	const result = inspectFolder(p, env);
	return typeof result === "string" ? undefined : result;
}

const unsafeDisplay = (p: string) => /[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/u.test(p);

export function trustedFile(p: string, dir: TrustedDir, env: Env): boolean {
	if (trustedDir(dir.path, env)?.path !== dir.path) return false;
	const real = physical(p);
	if (real === null || real === dir.path || !within(real, dir.path) || forbidden(p, real, env)) return false;
	return !fileReview(p, real, env) && !isCodeBearingPath(p, env, real);
}

interface FileReview {
	why: string;
	by: "human" | "jev";
}

function fileReview(p: string, real: string, env: Env): FileReview | undefined {
	if (isSecretPath(p, env, true) || isSecretPath(real, env, true)) return { why: SECRET_FILE, by: "human" };
	const only = personOnly(p, env) ?? personOnly(real, env);
	if (only) return { why: only, by: "human" };
	const st = fs.lstatSync(real, { throwIfNoEntry: false });
	if (st && (!st.isFile() || st.nlink !== 1)) return { why: "not a single regular file", by: "human" };
	return undefined;
}

/** Why this project file still needs individual review, including when a saved allow matches its name. */
export function projectFileReview(p: string, env: Env): FileReview | undefined {
	// SPEC-boundary I.never: no saved rule, trusted folder or classifier allow covers an edit or write there (refusal at T22),
	// inside the project or not (review F3).
	const only = personOnly(p, env);
	if (only) return { why: only, by: "human" };
	const real = physical(p);
	const code = isCodeBearingPath(p, env, real) ? { why: "code-bearing project file", by: "jev" as const } : undefined;
	if (!inProject(p, env)) return code;
	if (real === null) return { why: "unresolved path", by: "human" };
	const home = physical(env.home) ?? env.home;
	const contained = [env.root, ...(env.roots ?? [])].some((root) => {
		const dir = physical(root);
		return dir !== null && !within(home, dir) && real !== dir && within(real, dir);
	});
	if (!contained) return { why: "file outside the project", by: "human" };
	if (overlapsProtectedDir(p, real, env)) return { why: "protected directory", by: "human" };
	const review = fileReview(p, real, env);
	if (review || code) return review ?? code;
	if (env.fileTrustDisabled) return { why: "the session read secret or third-party content", by: "jev" };
	return undefined;
}

const key = (dir: TrustedDir) => createHash("sha256").update(dir.path).digest("hex");

/** Each grant has its own file, so grants in other sessions cannot overwrite a revocation. */
export class TrustedDirs {
	constructor(private directory: string) {}

	stored(): TrustedDir[] {
		let entries: fs.Dirent[];
		try {
			entries = fs.readdirSync(this.directory, { withFileTypes: true });
		} catch {
			return [];
		}
		return entries.flatMap((entry) => {
			if (!entry.isFile() || !/^[a-f0-9]{64}$/.test(entry.name)) return [];
			try {
				const data: unknown = JSON.parse(fs.readFileSync(path.join(this.directory, entry.name), "utf8"));
				if (!data || typeof data !== "object" || !("path" in data) || typeof data.path !== "string") return [];
				const dir = { path: data.path };
				return path.isAbsolute(dir.path) && path.resolve(dir.path) === dir.path && !unsafeDisplay(dir.path) && key(dir) === entry.name ? [dir] : [];
			} catch {
				return [];
			}
		});
	}

	inventory(env: Env) {
		return this.stored().map((dir) => {
			try {
				const result = inspectFolder(dir.path, env);
				const reason = typeof result === "string" ? result : result.path !== dir.path ? "Path now resolves to a different directory." : undefined;
				return { dir, reason };
			} catch {
				return { dir, reason: "Cannot inspect the directory." };
			}
		});
	}

	list(env: Env): TrustedDir[] {
		if (folderTrustRefusal(env)) return [];
		return this.inventory(env).filter((row) => !row.reason).map((row) => row.dir);
	}

	grant(shown: TrustedDir, env: Env): boolean {
		const dir = trustedDir(shown.path, env);
		if (dir?.path !== shown.path) return false;
		const tmp = path.join(this.directory, randomUUID());
		try {
			fs.mkdirSync(this.directory, { mode: 0o700, recursive: true });
			fs.writeFileSync(tmp, JSON.stringify(dir) + "\n", { mode: 0o600, flag: "wx" });
			fs.renameSync(tmp, path.join(this.directory, key(dir)));
			return true;
		} catch {
			if (fs.existsSync(tmp)) fs.rmSync(tmp, { force: true });
			return false;
		}
	}

	revoke(dir: TrustedDir): boolean {
		try {
			fs.unlinkSync(path.join(this.directory, key(dir)));
			return true;
		} catch (err) {
			if ((err as NodeJS.ErrnoException).code === "ENOENT") return false;
			throw err;
		}
	}
}
