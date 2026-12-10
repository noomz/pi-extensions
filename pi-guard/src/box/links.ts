/**
 * Spec 2026-12-10, review 7 F1: a boxed run may make symlinks (builds do), and one inside a root that leads into the
 * scratch volume would let unboxed tools read files with protected names that no name rule ever saw. After each run
 * these links are found and removed. A folder the walk cannot read is reported so the caller fails closed.
 */
import fs from "node:fs";
import path from "node:path";

/** Hops followed in a chain of links, as the kernel's own limit (MAXSYMLINKS). */
const MAX_HOPS = 32;

/** p with its deepest existing ancestor resolved: the real place a path names even when its end does not exist. */
function realish(p: string): string {
	const rest: string[] = [];
	for (let a = p; ; a = path.dirname(a)) {
		try {
			return path.join(fs.realpathSync(a), ...rest.reverse());
		} catch {
			if (a === path.dirname(a)) return p;
			rest.push(path.basename(a));
		}
	}
}

/** Symlinks under roots that lead into mount (directly, relatively, through other links, or dangling), and dirs the walk could not read. */
export function scratchLinks(roots: string[], mount: string): { links: string[]; unreadable: string[] } {
	const places = [...new Set([mount, realish(mount)])];
	const into = (p: string) => places.some((m) => p === m || p.startsWith(`${m}/`));
	const leadsInto = (link: string) => {
		let cur = link;
		for (let i = 0; i < MAX_HOPS; i++) {
			let target: string;
			try {
				target = fs.readlinkSync(cur);
			} catch {
				return false;
			}
			cur = path.resolve(path.dirname(cur), target);
			if (into(cur) || into(realish(cur))) return true;
		}
		// A chain this long is no build's: treat it as leading anywhere.
		return true;
	};
	const links: string[] = [];
	const unreadable: string[] = [];
	for (const root of roots) {
		const stack = [root];
		while (stack.length) {
			const dir = stack.pop() as string;
			let entries: fs.Dirent[];
			try {
				entries = fs.readdirSync(dir, { withFileTypes: true });
			} catch {
				unreadable.push(dir);
				continue;
			}
			for (const e of entries) {
				const p = path.join(dir, e.name);
				if (e.isSymbolicLink()) {
					if (leadsInto(p)) links.push(p);
				} else if (e.isDirectory()) stack.push(p);
			}
		}
	}
	return { links, unreadable };
}
