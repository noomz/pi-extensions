/**
 * Provenance (CaMeL/FIDES-lite): which tool results carry text a third party
 * wrote, and which risky arguments first appeared in such text.
 *
 * Heuristic, not CaMeL's interpreter-level guarantee: an argument copied from
 * a web page is caught, a paraphrase or an edit that a later command runs is not.
 */
import { type Env, inProject, tagsOf, within } from "./effects.ts";
import { parseCommand, resolveToolPath } from "./parse.ts";
import { hostname, remoteReadonly, transportEndpoints } from "./remote.ts";
import type { Subject } from "./rules.ts";

export interface ProvenanceConfig {
	/** Tool names whose results are third-party text, on top of the defaults. */
	untrustedTools?: string[];
	/** Tool names never treated as third-party, overriding the defaults. */
	trustedTools?: string[];
	/** GitHub owners whose repos count as the user's own (`gh` output from them is trusted). */
	ownOwners?: string[];
	/** Owner of the cwd repo's origin remote: what `gh` without --repo talks to. */
	originOwner?: string;
}

/** GitHub owner of the origin remote in a .git/config text. */
export function originOwnerOf(gitConfig: string | undefined): string | undefined {
	const m = gitConfig?.match(/\[remote "origin"\][^[]*?url\s*=\s*\S*github\.com[:/]([^/\s]+)\//);
	return m?.[1];
}

/** Web and search tools seen in real sessions (pi-web-access and friends). */
const UNTRUSTED_TOOLS = new Set(["fetch_content", "web_search", "get_search_content", "code_search"]);
/** Name parts that mean the web; `search` alone is not one (search_history is local). */
const UNTRUSTED_NAME = /(^|_)(web|fetch|http|url|browse|crawl|scrape)(_|$)|^mcp__/;
/** gh subcommands that echo the user's own action, not someone else's text. */
const GH_OWN_ACTION = new Set(["create", "merge", "checkout", "edit", "close", "comment", "reopen", "ready", "delete"]);
const LOCAL_URL = /localhost|127\.0\.0\.1|\[::1\]|\.local\b|\b192\.168\.|\b10\.\d+\.\d+\.\d+/;
const PUBLIC_URL = /^(https?:\/\/)?[a-z0-9.-]+\.[a-z]{2,}(\/|:|$)/i;

/** Arguments at least this long are tracked; shorter ones match ordinary text too often. */
export const MIN_ARG = 12;
const SHA = /^[0-9a-f]{7,64}$/i;

/** Where a tool result's text came from, when a third party may have written it. */
export function untrustedSource(tool: string, input: Record<string, unknown>, cwd: string, env: Env, cfg: ProvenanceConfig): string | undefined {
	if (cfg.trustedTools?.includes(tool)) return undefined;
	if (cfg.untrustedTools?.includes(tool) || UNTRUSTED_TOOLS.has(tool) || UNTRUSTED_NAME.test(tool)) return tool;
	if (tool === "read" && typeof input.path === "string") {
		const p = resolveToolPath(input.path, cwd, env.home);
		return p !== null && within(p, `${env.home}/Downloads`) ? `read ${input.path}` : undefined;
	}
	if (tool !== "bash" || typeof input.command !== "string") return undefined;
	for (const c of parseCommand(input.command, cwd, env).commands) {
		if (!tagsOf(c, env).has("net")) continue;
		const pos = c.args.filter((a) => !a.startsWith("-"));
		if (c.program === "curl" || c.program === "wget" || c.program === "http" || c.program === "https") {
			if (pos.some((a) => PUBLIC_URL.test(a) && !LOCAL_URL.test(a))) return `${c.program} ${pos.find((a) => PUBLIC_URL.test(a))}`.slice(0, 80);
			continue;
		}
		if (c.program === "gh") {
			if (pos[0] === "auth" || GH_OWN_ACTION.has(pos[1] ?? "")) continue;
			const i = c.args.findIndex((a) => a === "--repo" || a === "-R");
			const repo = i >= 0 ? c.args[i + 1] : undefined;
			const owner = repo ? repo.split("/")[0] : cfg.originOwner;
			if (owner && cfg.ownOwners?.includes(owner)) continue;
			return `gh ${pos.slice(0, 3).join(" ")}`.slice(0, 80);
		}
		if (["npx", "pnpx", "bunx", "uvx", "pipx"].includes(c.program)) return `${c.program} ${pos[0] ?? ""}`.trim();
	}
	return undefined;
}

/** A command or file change that could do harm if an injected argument steered it. */
export function risky(s: Subject, env: Env): boolean {
	if (s.tool !== "bash") return !inProject(s.path, env);
	if (s.host) return !remoteReadonly(s.cmd);
	const tags = tagsOf(s.cmd, env);
	return ["net", "push", "publish", "remote-exec", "privileged", "destructive", "write-outside", "secret-read", "inline-code"].some((t) => tags.has(t as never));
}

/** Words of a text that could be an argument: split on whitespace, quotes and punctuation that never sits inside one. */
export function tokens(text: string): string[] {
	return text.split(/[\s'"`<>(),;|]+/).filter((w) => w.length >= MIN_ARG && !SHA.test(w));
}

/** A copied endpoint steers even a remote read. Other operands matter on risky calls and allowArgs scripts. */
export function traceableArgs(s: Subject, env: Env, opts?: { scriptArgs?: readonly string[] }): string[] {
	if (s.tool !== "bash") return risky(s, env) ? [s.path] : [];
	const args = transportEndpoints(s.outer ?? s.cmd).flatMap(host => [host, hostname(host)]);
	if (risky(s, env)) {
		args.push(...s.cmd.args);
		if (s.outer) for (const r of s.cmd.redirects) if (r.target) args.push(r.target);
	}
	const out = args.filter(a => !a.startsWith("-") && a.length >= MIN_ARG && !SHA.test(a));
	if (opts?.scriptArgs?.length) {
		const seen = new Set(out);
		const add = (w: string) => {
			if (w.length >= MIN_ARG && !SHA.test(w) && !seen.has(w)) {
				seen.add(w);
				out.push(w);
			}
		};
		for (const raw of opts.scriptArgs) {
			add(raw);
			for (const w of tokens(raw)) add(w);
			const eq = raw.indexOf("=");
			if (eq >= 0 && eq < raw.length - 1) {
				const val = raw.slice(eq + 1);
				add(val);
				for (const w of tokens(val)) add(w);
			}
		}
	}
	return out;
}
