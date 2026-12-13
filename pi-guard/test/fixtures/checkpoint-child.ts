/** Child process for test/checkpoint.test.ts: holds the store lock, or snapshots a root. */
import { CheckpointStore } from "../../src/checkpoint/store.ts";
import { withStoreLock } from "../../src/checkpoint/lock.ts";

const [mode, base, arg, home] = process.argv.slice(2);
if (mode === "hold") {
	await withStoreLock(base, ["store"], async () => {
		console.log("held");
		await new Promise((r) => setTimeout(r, Number(arg)));
	});
} else {
	const r = await new CheckpointStore(base, { home }).snapshot([arg], "child");
	console.log(JSON.stringify(r));
}
