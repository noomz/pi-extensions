/** Runs under plain node (no bun): takes the lock, then snapshots a root. */
import { withStoreLock } from "../../src/checkpoint/lock.ts";
import { CheckpointStore } from "../../src/checkpoint/store.ts";

const [base, root, home] = process.argv.slice(2);
let locked = false;
await withStoreLock(base, ["store"], async () => {
	locked = true;
});
const r = await new CheckpointStore(base, { home }).snapshot([root], "node");
console.log(JSON.stringify({ locked, ok: r.ok, checkpoints: r.ok ? r.checkpoints.length : r.why }));
