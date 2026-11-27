/**
 * Print every pi-guard screen with ANSI colours: `bun bench/ui-preview.ts [width]`.
 * Width defaults to the terminal width (or 100).
 */
import { OffState, offScreen, renderAsk, renderRules, renderTranscript } from "../src/ui.ts";
import { ansiTheme as t, folderSample, mainSample, rmSample, rulesSample, sshSample, taintSample, transcriptSample } from "./ui-samples.ts";

const width = Number(process.argv[2]) || process.stdout.columns || 100;
const title = (s: string) => console.log(`\n${t.bold(t.fg("dim", `── ${s} (${width} cols) `.padEnd(width, "─")))}`);
const print = (lines: string[]) => console.log(lines.join("\n"));

title("Main: ask card");
const main = mainSample();
print(renderAsk(main.model, main.state, width, t));

title("Main: → → → moves the focus to Deny");
const focused = mainSample();
for (let i = 0; i < 3; i++) focused.state.handle("right");
print(renderAsk(focused.model, focused.state, width, t));

title("SSH heredoc");
const ssh = sshSample();
print(renderAsk(ssh.model, ssh.state, width, t));
ssh.state.handle("e");
print(renderAsk(ssh.model, ssh.state, width, t));

title("Remember: Always… step");
main.state.handle("a");
print(renderAsk(main.model, main.state, width, t));

title("Details");
const det = mainSample();
det.state.handle("e");
print(renderAsk(det.model, det.state, width, t));

title("Ask card: nothing can be remembered (rm -rf dist)");
const rm = rmSample();
print(renderAsk(rm.model, rm.state, width, t));

title("Trust a folder on an edit card");
const folder = folderSample();
print(renderAsk(folder.model, folder.state, width, t));

title("Tainted: wants to send data out");
const taint = taintSample();
print(renderAsk(taint.model, taint.state, width, t));
title("Tainted: d Show diff");
taint.state.handle("d");
print(renderAsk(taint.model, taint.state, width, t));

title("/guard off: Keep on has the focus");
const off = new OffState();
print(offScreen(off, width, t).lines);
title("/guard off: → moves the focus to Turn off");
off.handle("right");
print(offScreen(off, width, t).lines);

title("Blocked + transcript tags + footer status");
const tr = transcriptSample();
print(renderTranscript(tr.blocked.reason, tr.rows, { auto: 18, asking: 0, blocked: 1 }, width, t));

title("/guard rules manager");
const rules = rulesSample();
print(renderRules(rules.state, width, t));
