/** Review C1 D (test/log-watch.test.ts): a stand-in pi that starts a denial watch, says so, and waits to be killed. */
export {};
const { watchSandboxLog } = await import(process.argv[2]);
const w = await watchSandboxLog(5000);
console.log(w ? "ready" : "none");
setInterval(() => {}, 1000);
