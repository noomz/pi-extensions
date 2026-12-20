# pi-guard boundary step 2 (T23): doors and tools — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking. Each task is sized for one fresh implementer subagent: it names its files, the code it starts from, the tests to add and the commands that prove it.

**Goal:** Ship step 2 of the session-boundary redesign on macOS. A boxed process reaches a host program only through a door: a unix socket in a folder the box cannot write, a compiled in-box client `guard-door`, and a caller check that the kernel vouches for (P2.1). `ps` and `pgrep` work through a fixed process-list helper (P2.1). Tool admission reads its list from the person's settings, and a refused tool names `/guard admit <tool>` (P2.5). `ssh`, `scp`, `rsync` and git remote commands run at built-in doors with today's checks unchanged, and a card may put an ssh host in the task for the session (P2.2). Any other host program, herdr included, runs at a plain door after a card that shows the exact argv, inside a provisional budget (P2.3). A refused socket connect gets its own card (P2.4). Every standing write this step would add (`/guard admit`, a standing door call, socket or machine) is refused with the P1.4 message, because no confirm step yet holds against typed input.

**Architecture:** One C source, `pi-guard/door/guard-door.c`, compiled at `session_start` into a content-addressed folder the box can read and execute but never write. It has two roles. As the **relay** (`guard-door --relay`, started by pi-guard on the host, one per session), it owns the session's door socket, reads each caller's pid with `LOCAL_PEERPID`, checks with `sandbox_check` that the pid is in this session's box (prototype 1's predicate, a marker per run), reads the caller's real cwd with `proc_pidinfo`, and passes `{run, pid, cwd, argv}` to pi-guard as JSON lines over stdio. As the **client** (`guard-door <program> <args>`, or a symlink named after the program, first in the box `PATH`), it sends its expanded argv and prints what comes back. pi has to run on node (`#!/usr/bin/env node` in pi's `cli.js`), and node cannot read `LOCAL_PEERPID` or call `sandbox_check`, so the caller check has to live in the compiled relay. pi-guard (TypeScript) holds every decision: a pure `doorVerdict` in `src/door/verdict.ts` that props, Z3 and Dafny target, a door card shown from the socket message while the boxed process waits (`P2-card-timing.md` variant BS), and the program run without a shell with a clean environment. Answers live in `BoxState` beside the P1.3 wall answers and are keyed by the existing `crossingKey` kinds (`door`, `helper`, `socket`, `machine`, plus a new `builtin`). The `Boundary` value gains its `doors`, `sockets`, `machines` and `tools` arrays, so the view and the prompt list them (`V36`).

**Tech Stack:** TypeScript ESM, Bun (`bun test`), node (pi's runtime), C (Apple clang from the Command Line Tools or Xcode), macOS `sandbox-exec` (SBPL), `libproc` / `sandbox_check`, Z3 (`test/z3`), Dafny 4.11 (on oma only), fast-check.

**Spec and sources** (the spec files are at the worktree root; everything else is untracked and lives only in the main checkout, so use absolute paths):
- `SPEC-boundary.md`: row `T23`, `§C` (give-ups 4, 6, 7; Known limits: door = host execution, door program that types into pi's terminal; Open: confirm step), `I.boundary`, `I.never`, `I.wall`, `I.door`, `I.keep`, `V34`..`V38`.
- `SPEC-decidable.md`: `I.admit`, `I.budget`, `I.card`, `I.record`, `V17`..`V33`, `§B` `B25` (the herdr socket dead end).
- Roadmap, "Rules for every PR", "Step 2 (T23)" and "Revision 2": `/Users/noomz/Projects/Opensources/pi-extensions/docs/superpowers/plans/2026-12-17-pi-guard-session-boundary-roadmap.md` (lines 54-104, 236-313, 472-494).
- Step 1 plan (format, harness, Dafny recipe, OQ1-16): `/Users/noomz/Projects/Opensources/pi-extensions/docs/superpowers/plans/2026-12-20-pi-guard-boundary-step1.md` (Task 0 step 4 is the oma recipe; Task 17 the gate).
- Card timing: `/Users/noomz/Projects/Opensources/pi-extensions/.planning/research/redesign/P2-card-timing.md` (a card from a socket message draws and is answered while the bash call runs; the hold comes from the waiting process; every awaited card has a timeout or a signal; close orphaned cards by signal).
- Prototypes 1 and 2 (membership scan, door, 2.4 ms C client): `/Users/noomz/Projects/Opensources/pi-extensions/.planning/research/redesign/P-prototypes.md` lines 12-131.
- Attribution and the door job: `/Users/noomz/Projects/Opensources/pi-extensions/.planning/research/redesign/P2-attribution-doorjob.md`.
- Typed-input confirm hole and P1.4 review: `/Users/noomz/Projects/Opensources/pi-extensions/.planning/STATE-step1.md` (10:51 entry) and `/Users/noomz/Projects/Opensources/pi-extensions/.planning/research/redesign/R-gemini-review-p14.md`.
- Stuck sessions F1..F5: `/Users/noomz/Projects/Opensources/pi-extensions/.planning/research/redesign/B-sessions.md`.

All code paths below are relative to `pi-guard/` in the worktree `/Users/noomz/Projects/Opensources/pi-extensions-worktrees/t23-step2`. Run every command from `/Users/noomz/Projects/Opensources/pi-extensions-worktrees/t23-step2/pi-guard` unless a step says otherwise. Line numbers were read at `c31d928` (code as at `f432068`) on 2026-12-20; re-check them with `/opt/homebrew/bin/rg -n` before editing, since earlier tasks move them. Review round 1 (Gemini, end of this file) amended D2, D6, D7, D8, Tasks 4, 6, 7, 9, 10, 11, 13, 14, 15, 18, 20, 22, Open questions 5, 8, 13, 15 and added Task 5b and Open questions 21-24; its line numbers were read at `326e20d`.

## Overrides of the roadmap

These replace parts of the roadmap's "Rules for every PR" for this step only.

1. **One branch, stacked commits.** All five PRs land as commits on `feat/pi-guard-boundary-step2` in this worktree (base `c31d928`: `f432068` = step 1 end, plus the `T23` status flip). No per-PR worktree, no merge, no push, no install; the owner merges the whole step. A "PR" is a group of commits whose last commit message names it (`T23 P2.x: ...`).
2. **Order.** P2.1 ∥ P2.5, then P2.2 → P2.3 → P2.4 in series after P2.1. P2.5 needs no door. To run it beside P2.1, build it in a scratch worktree (`/opt/homebrew/bin/git -C .. worktree add /private/tmp/pg-t23-p25 -b tmp/t23-p25 c31d928`), then rebase its commits onto the last P2.1 commit, re-run its tests and Dafny on oma after the rebase (both edit `extensions/guard.ts`, `test/extension.test.ts`, `proofs/Decide.dfy` and the counts in `proofs/README.md`), cherry-pick onto this branch and remove the scratch worktree with `git worktree remove`. Built serially instead, P2.5 goes right after P2.1.
3. **Base builds.** "The branch point" in every Live and Perf item means `f432068`, extracted in Task 0 to `/tmp/pg-base-t23/pi-guard`. "The previous build" in load tests means both `aeb7e07` (installed) and `f432068`. The `V17` baseline stays `aeb7e07` (`SPEC-boundary.md` `§C`).
4. **Outside review instead of owner review.** Each PR the roadmap marks "review: owner" ends with a read-only Codex or Gemini (`agy`) review, alternating. P1.4 and the step 1 gate ended on Gemini, so: P2.1 Codex, P2.5 Gemini, P2.2 Codex, P2.3 Gemini, P2.4 Codex. If Codex hangs again ("Reconnecting... waiting for network", step 1 log), use Gemini with the step 1 recipe (headless `agy` with read-only allow rules, file list in an untracked `.review/`, deleted before the gate). Recipe: step 1 plan, "Outside review".
5. **Standing writes refused (decision 3).** No confirm step yet holds against keys typed into pi's pane 300 ms apart (P1.4 Task 15). So `/guard admit <tool>` (the write), a standing exact door call, a standing socket answer and a standing machine answer are each refused with `not available yet: needs a confirm step typed input cannot pass`, and the rest of each PR lands. `standing.json` keeps no reader and no writer (as after P1.4). Task 21 is an optional confirm prototype for the owner; nothing depends on it.
6. **Budget (decision 2).** `T13`'s numbers are not out yet (report due about 2026-12-23). `src/budget.ts` holds provisional named constants marked `pending T13 report (~2026-12-23)`. Tests read the constants, never literals, so the report changes one file.
7. **Declared intermediate states.** Nothing is installed until the gate, so a PR may leave a path the next PR finishes; each such state is named in its PR's "Between PRs" line. No PR leaves a call that `aeb7e07` refused or asked now running unasked (`V17`), even between PRs.
8. **Open questions live in this file** (section at the end). Tasks follow the recommendations; an owner overrule changes the named task.

## Design decisions this plan fixes (each names its open question)

- **D1 Native caller check.** The relay is C (Architecture). It refuses, and closes the connection without passing it on, when the peer pid is not sandboxed, when the run marker named by the client is not writable for that pid, or when the control path is writable for it (prototype 1: both tests are needed; 515 unsandboxed pids pass a marker test alone). pi-guard then refuses a run id that is not in flight in this session (no jobs until `T24`). The relay exits on stdin EOF, since rpc mode can end without `session_shutdown` (`P2-card-timing.md`, DAN); pi-guard also kills it at `session_shutdown` and on a session reset. (Open question 1.)
- **D2 Places.** Door home `DOOR_HOME = ~/.local/state/pi-guard`: `bin/<hash>/guard-door` and its program symlinks, `s/<session8>.sock` (well inside the 104-byte `sun_path` limit; tested), `build.log`. Run markers in a sibling `~/.local/state/pi-guard-run/<session8>/<run>/probe`, plus `~/.local/state/pi-guard-run/control`. Not under `~/.pi`: `.pi` is in `HIDDEN_DIRS` and the profile's last block denies `file-read*` there, so the box could not exec the client. `DOOR_HOME` joins `NEVER_WRITTEN` (so `containsNever` stops any folder card offering it, and the final never block denies its writes). The marker folder must not be in the never list: the final never deny would beat the marker allow and every caller would fail. It must not be under a shared writable dir either (`/tmp`, scratch tmp and cache are shared across sessions, so another session's box would pass). As built: `<session8>` is the first 8 hex chars of the session id's sha256 (`src/door/places.ts:37`), not the id's prefix (UUIDv7 ids share their first chars). Review F3 (Task 5b item 1): the marker root is never offered by a wall card and never written by the file tools (`containsNever`, `ungrantable`, `neverListEntry`, `personOnly`), and the profile denies the box reading it with its own `file-read*` line; it stays out of `NEVER_WRITTEN` and `HIDDEN_DIRS`, which feed the profile's final never block and would beat the marker allow. (Open question 2.)
- **D3 Build.** Tracked source `door/guard-door.c`. At `session_start`, `src/door/build.ts` finds a compiler without the GUI install prompt that `/usr/bin/cc` can raise: `xcode-select -p` exits 0, then `xcrun --find clang`. It hashes the source, `clang --version` and `uname -m` (sha256), and reuses `bin/<hash>/guard-door` when present and executable; otherwise it compiles into a temp name in `bin/` and renames. The build runs async; doors are off until it is ready. No compiler, or a failed build: doors are off for the session, every call keeps the `f432068` route (`V17`-safe), the boundary view says `doors: off (no C compiler: xcode-select --install)`, and `V34`'s `T23` stage does not hold for that session (stated in the README). (Open question 3.)
- **D4 Shims.** A per-session `bin` dir `DOOR_HOME/p/<session8>/` of symlinks to the client is first in the box `PATH`: `ps`, `pgrep` (P2.1), `ssh`, `scp`, `rsync`, `git` (P2.2), `herdr` from session start (P2.3, Open question 9), and a program first allowed at a plain door (P2.3). `git` sends every call out; pi-guard answers a local subcommand with `local <abs path of git>` and the client `execv`s that path inside the box, never through `PATH`. A program called by absolute path (`/usr/bin/ssh`) still meets the box's walls, and its `V38` text names the door. (Open question 9.)
- **D5 Routing until `T27`.** On Seatbelt with doors ready, `outsideReason` (`src/box/boxable.ts:49`) skips a command a door serves: `host-only` for `ps`/`pgrep` (P2.1) and `herdr` (P2.3), `remote`/`net`/`publish` for ssh, scp, rsync and git remote commands (P2.2), and herdr's `net` (screen) and `remote-exec` (act) tags (P2.3). One predicate, `doorServed(c, doors)`, in `src/door/served.ts`. Linux, doors off, `/guard off` and a session whose box is off keep the `f432068` route, `HOST_ONLY`, `herdrKind`, follow-the-box and related-call cards (`V33` until `T27`). Decision tags do not change, so the `BASE_ALL=1` sweep stays `MOVED = {}`. (Open question 19.)
- **D6 Door checks, in order, on the expanded argv** (the static gate saw only the text): (1) the caller (D1); (2) `hard-deny`, then saved deny rules, on the argv as one command; (3) the monitor (`§C`: applied at every door call); (4) the program, resolved on pi's host `PATH` with every dir inside a boundary folder, scratch or a cache dropped: refused if not found, if the box can write it, or if it is a refused door program (Open question 5); (5) an argument naming a guard path (`isGuardPath`) or a never-list entry, or a relative path argument: refused; (6) `serviceKind` start: refused (`V23`); (7) the budget (P2.3); (8) a session marked by a secret read: every door call asks, whatever answer exists; (9) an answer in scope (session, machine, once), else a card. A saved allow rule never skips a door card (Open question 8). Pure in `doorVerdict`. (Open questions 5, 8, 17.) Review round 1: step 5 reads flag values (`--x=v`, `-xv`, `file://`) and refuses secret names too (Task 5b item 3); the built-in `git` and `rsync` branches classify their own operands and dispatch a local call (`local`) before steps 5, 7 and 8, since a remote name such as `origin` is no path (Task 10 item 6, review F11a); step 2 for ssh is the full decide on the argv text, so a remote script meets `hardDenyBash` with `REMOTE_ENV` and host-scoped deny rules as at `src/decide.ts:255` (review F2b). Review P2.2 (Codex, end of this file; owner decision 2026-12-20 21:20 ICT "Allowlists + no scp/rsync"): the git and ssh option checks are allowlists, git's repo config is an allowlist of keys read under the door's own setup, a saved ask rule and provenance (`mustAsk`) and a push in a remote script outrank every reusable answer at step 9, a git exact-call answer names its folder, repo and remotes, and every door kind passes one pre-start choke point (`DoorServer.handle`, `atChoke`): no person present refuses any run on an earlier answer, the monitor's mark is read live, git's checks run again, and an exact-call grant is written only after its program started. `scp` and `rsync` are no longer built-in doors (Task 10 item 8).
- **D7 Card from a socket message.** The socket handler has no `ctx`. `startBox` sets `PI_GUARD_RUN=<runId>` in the box env and pi-guard maps run id → `{ ctx, toolCallId, signal, generation }` while the call is in flight. The door card reuses `show()`'s `{ timeoutMs, signal, onTimeout, onAbort }` (P1.3), the P1.3 card queue (never two cards open), `BoxState` answers and refusals, and appends a `wall-card` entry whose card has `kind: "door" | "helper" | "builtin" | "socket" | "machine"`. The client's read timeout is the card timeout + 10 s until the call is answered; once the server sends its `s` (started) frame the client waits for `x` or a hang-up with no timeout of its own, and the call's end kills the program (`abortRun`). Without that frame an approved program silent for longer than the wait would end with exit 75 as "waiting" (review F8c; Task 5b item 4). On card timeout the client prints `pi-guard: waiting for the person (no answer yet); run it again to ask again` and exits 75: waiting, not a refusal (`V28`, `V38`). No UI: refused with a `V38` line. The call ending or Esc aborts the card by signal (`P2-card-timing.md` BX). (Open question 6.)
- **D8 Door process.** Spawned by pi-guard with `execFile` semantics (no shell), stdin closed, env from an allowlist (`HOME`, `USER`, `LOGNAME`, `LANG`, `LC_*`, `TERM=dumb`, the host `PATH`; `SSH_AUTH_SOCK` for built-in doors only; for `herdr` only `HERDR_SOCKET_PATH` and `HERDR_ENV`, never `HERDR_PANE_ID`, `HERDR_TAB_ID` or `HERDR_WORKSPACE_ID`, because herdr takes a missing target from `$HERDR_PANE_ID`, which is pi's own pane (review F9)), `cwd` = a fixed empty folder outside the session's folders (git: the repo, behind `gitPreflight`). Review P2.2: the door program's `PATH` drops every folder the box can write; host git runs with `GIT_CONFIG_NOSYSTEM=1`, a guard-owned empty `GIT_CONFIG_GLOBAL` and `GIT_TERMINAL_PROMPT=0`, and `-c` pins for an empty guard-owned `core.hooksPath`, fsmonitor off, `protocol.ext.allow=never`, no credential helper, askpass or gpg program, and no submodule recursion (`src/door/git-host.ts`); git's argv is the canonical call with `-C` consumed into its `cwd`. Output streams back through the relay as base64 frames; the client writes them to fd 1 and 2 and exits with the program's code. A door process that outlives its call is killed with its process group when the call ends (no jobs until `T24`). (Open question 20.)

## Global Constraints

- macOS only. Every routing and door change is gated on `boxDeps.backend?.name === "seatbelt"` and `doors.ready`. Each PR that changes routing adds a unit test with a bwrap-named fake backend and one with doors off that shows the `f432068` route.
- `V17`: no question or refusal of `aeb7e07` goes away except under a give-up of `SPEC-boundary.md` `§C` (4, 6, 7 in this step), named in the commit message and in the PR's `V17` table. A question turned into a refusal is a tightening.
- `V34` staged at `T23`: on Seatbelt with doors ready, a host program runs only at a door. A call the box cannot serve for another reason (network other than ssh and git remotes, `T25`) keeps the `f432068` route.
- Standing answers: none written, none read (Override 5). A card answer never writes one (`V21`).
- New state (`admit` key, `DOOR_HOME`, new log entry fields) is additive: `aeb7e07` and `f432068` load with it present and ignore it (tested in P2.5 and P2.1, like P1.4's old-build test `test/fixtures/old-build-load.ts`).
- Verification of each task: `bunx tsc --noEmit` exits 0 and the task's `bun test <files>` exits 0. Last task of each PR: `bunx tsc --noEmit && bun test test`.
- Unit rule (roadmap): a behaviour change extends `test/props.test.ts`, `test/z3.test.ts` and `proofs/Decide.dfy` for its ids, with `test/z3/encode.ts` (standalone SMT helpers, not `Encoding.parts()`), `src/rules-z3.md` and `test/dafny/model.ts` in the same commit when they model it. Any `.dfy` edit makes `test/dafny/build/model.cjs` stale: run the oma recipe (step 1 plan Task 0 step 4, `/tmp/pg-dafny.sh`) before `bun test`, and update the counts table in `proofs/README.md`. Decide is 47 lemmas at `f432068`.
- Tests use fixture homes under `os.tmpdir()`; a test that needs the real `sandbox-exec` or a compiler skips with a printed reason when `process.platform !== "darwin"` or no compiler is found, and runs otherwise (on this Mac it runs; the gate counts it).
- Per-call data from real sessions is never committed. Totals only under `bench/results/`; rows under the gitignored `bench/results/private/`.
- Stage files by explicit path; never `git commit -a` or `git add -A`/`.`. Do not edit either spec file. Use `/opt/homebrew/bin/rg` and `/opt/homebrew/bin/git`; `git` and `ls` on PATH are wrappers. Do not use the `timeout` command.
- Commit messages: `T23 P2.x: <subject> (<ids>)`, ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Live harness (every PR)

As the step 1 plan's harness (`/tmp/pg-live/tunnelkeeper` clone, `pi -ne -e <worktree>/pi-guard`, the `pg` jq helper), with this worktree's path. A run that may write `~/.pi/agent/pi-guard.json` or `~/.pi/agent/pi-guard/standing.json` copies the file first and restores it after; `DOOR_HOME` is created by the branch build and may stay. Scenarios marked **owner-run** need the owner's keys, a VM or the owner; the implementer records "owner-run, not run" and runs the fallback.

**Unit-level fallback** (the pi model proxy and logins were down overnight, step 1 log 05:32 and 10:24): `bench/door-harness.ts` (Task 5) starts the real relay and the compiled client under the real `sandbox-exec` with `seatbeltProfile` output, drives `DoorServer` with a scripted card answerer instead of pi, and prints one line per scenario. It is the evidence of record when pi cannot run, and it runs in every PR anyway. Each PR names the harness scenarios it adds.

---

### Task 0: Baseline and base measurements

**Files:** create `bench/door-rtt.ts` (filled in Task 5; Task 0 adds only the base shape), extend `bench/session-start.ts` with `--doors`. Nothing in `src/` or `extensions/`.

- [ ] **Step 1: Check the worktree.** `/opt/homebrew/bin/git log -1 --format=%h` is `c31d928`; `git status --short` is clean; `test -d node_modules || bun install`; `mkdir -p test/dafny/build && cp /Users/noomz/Projects/Opensources/pi-extensions/pi-guard/test/dafny/build/model.cjs test/dafny/build/` if missing; `xcode-select -p` exits 0 (record the path and `xcrun clang --version`).
- [ ] **Step 2: Extract the base builds.** As step 1 Task 0 step 2, for `f432068` → `/tmp/pg-base-t23/pi-guard` and `aeb7e07` → `/tmp/pg-base-t23-aeb/pi-guard`, `node_modules` symlinked.
- [ ] **Step 3: Test and type baseline.** `bunx tsc --noEmit && bun test test 2>&1 | tail -5`. Expected: exit 0 (3431 pass / 33 skip / 0 fail at the step 1 gate). Write the counts in the commit body.
- [ ] **Step 4: Dafny baseline on oma.** `/tmp/pg-dafny.sh` recipe. Expected: Glob 13, Rules 19, Decide 47, 0 errors. If oma is unreachable, record "Dafny not run"; the gate then blocks.
- [ ] **Step 5: Base numbers.** `bun bench/session-start.ts /tmp/pg-base-t23/pi-guard` (p50, p95); `bun bench/latency.ts` p50; `tool_call` p50 for an admitted built-in reader through `bench/session-start.ts`'s fake pi (add a `--tool read` mode). Write them into `bench/RESULTS.md` under "Step 2 base (f432068)".
- [ ] **Step 6: Commit** `T23 P2.1: bench base for step 2 (session_start, tool_call, latency)` with the counts in the body.

---

## P2.1 Door socket, in-box client, caller check, process-list helper

Depends on P1.4. Lands `I.door` (socket, client, caller check, helper), `I.wall` (a door card is one question about one door call, shown while the process waits), `I.never` and `V37` (`DOOR_HOME` never written; the never block stays last), `V19` (a door call is owed its card), `V23` (`serviceKind` start refused at a door), `V27` (each door card readable), `V28` (an unanswered door card is waiting, not a refusal), `V33` (a refused helper is not asked again), `V34` stage `T23` (ps and pgrep only at the helper door), `V36` (doors in the view), `V38` (door refusals and waits told), `I.keep` (helper: once; standing refused). Removes nothing: `ps` and `pgrep` were a card at `aeb7e07` (`HOST_ONLY`) and are a helper card now.

Between PRs: herdr, ssh and git keep the `f432068` route; P2.2 and P2.3 move them.

Review focus (Codex): the caller check refuses an unboxed process and another session's box in the real profile; the door allow comes after both `network-outbound` denies and the never block stays last; the box can neither write `DOOR_HOME` nor bind a socket there; the helper's command does not change with the argv; no compiler → `f432068` route; Linux unchanged; no card left open after its call ends.

### Task 1: The C source and its build

**Files:** create `door/guard-door.c`, `src/door/build.ts`, `src/door/places.ts`; modify `src/box/policy.ts` (`NEVER_WRITTEN` gains `.local/state/pi-guard`); tests new `test/door-build.test.ts`, `test/box-policy.test.ts`.

- [ ] **Step 1: Failing tests** in `test/door-build.test.ts`:
  1. `doorPlaces(env, sessionId)`: socket path length < 104 bytes for a 40-char home; `bin`, `s` and `p` are under `DOOR_HOME`; markers under `~/.local/state/pi-guard-run`, never under `DOOR_HOME`.
  2. `buildPolicy(env, ...)`: no `writable` entry is at or above `DOOR_HOME` or the marker home; `DOOR_HOME` is in `policy.never`; neither is in `policy.hidden`; `containsNever(DOOR_HOME/..)` is true.
  3. `findCompiler(run)` with a fake runner: `xcode-select -p` failing → `undefined` and `/usr/bin/cc` never called; `xcrun --find clang` path returned otherwise.
  4. `buildDoor` with a fake compiler: same source + version → same hash folder, a second call does not compile; changed source → new folder; a failed compile → `{ ok: false, why }` and no file left at the final name.
  5. Real build (darwin with a compiler): the binary exists, is executable, `guard-door --version` prints the source hash.
  6. Run ids: ids made by `runIdOf` from real pi tool-call ids (`toolu_...`, `call_...`, ids with `|` or `:`) all pass the relay's run-id check (exported for the test as `guard-door --check-run <id>`); `.`, `..`, `a/b` and an empty id fail.
- [ ] **Step 2: Implement.**

```ts
// src/door/places.ts
export interface DoorPlaces { home: string; bin: string; socket: string; shims: string; markers: string; control: string }
export function doorPlaces(env: Env, sessionId: string): DoorPlaces
// src/door/build.ts
export type Built = { ok: true; path: string; hash: string } | { ok: false; why: string };
export function findCompiler(run: Runner): Promise<string | undefined>
export function buildDoor(places: DoorPlaces, run: Runner): Promise<Built>   // never throws
```
`door/guard-door.c` (one file, no dependencies beyond libSystem): client mode (argv[0] basename ≠ `guard-door`, or `guard-door <program> ...`), relay mode (`--relay <socket> <markers> <control>`), `--version`. Client: connect to the socket named by `PI_GUARD_DOOR`, send one JSON line `{run, argv}` (`run` from `PI_GUARD_RUN`), read frames `{"o"|"e": base64}`, `{"local": path}` (execv it with the original argv), `{"x": code}`; read timeout from `PI_GUARD_DOOR_WAIT_MS`. Relay: `listen`, per connection `getsockopt(LOCAL_PEERPID)`, `sandbox_check(pid, NULL, 0)`, `sandbox_check(pid, "file-write-data", SANDBOX_FILTER_PATH|SANDBOX_CHECK_NO_REPORT, <markers>/<run>/probe)` = 0 and the same for `control` ≠ 0, `proc_pidinfo(PROC_PIDVNODEPATHINFO)` for the cwd; the run id must match `^[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}$`, the shape `runIdOf` makes (`src/box/run.ts:253`: the tool-call id with every char outside `[\w.-]` turned into `_`, cut to 64, then `-` and 8 hex), so it is one path component and never `.` or `..`. Task 1 test 6 feeds real pi tool-call ids through `runIdOf` and the relay's check. A refused connection gets one frame `{"e": ...}`, `{"x": 126}` and is never passed on. Accepted: one JSON line on stdout `{id, run, pid, cwd, argv}`; frames for `id` arrive on stdin and are copied to that connection. Stdin EOF → close the socket, unlink it, exit.
- [ ] **Step 3: Run:** `bunx tsc --noEmit && bun test test/door-build.test.ts test/box-policy.test.ts test/written.test.ts`.
- [ ] **Step 4: Commit** `T23 P2.1: guard-door C source, content-hashed build, door places outside the box's writes (I.door, V37)`.

### Task 2: The profile lets the box reach its door, nothing more

**Files:** modify `src/box/types.ts` (`BoxPolicy.door?: { socket: string; marker: string }`), `src/box/policy.ts` (`buildPolicy` takes `opts.door`), `src/box/seatbelt.ts` (`seatbeltProfile` and the boxed process env), `src/box/run.ts` (`startBox` creates the run marker, passes `door`, sets `PI_GUARD_RUN`, `PI_GUARD_DOOR`, `PI_GUARD_DOOR_WAIT_MS`, puts the shim dir first in `PATH`; removes the marker in `finishBox`); tests `test/box-seatbelt.test.ts`, `test/box-extension.test.ts`.

- [ ] **Step 1: Failing tests.**
  1. Profile text: the line `(allow network-outbound (remote unix-socket (path-literal "<socket>")))` appears once, after both `(deny network-outbound ...)` lines; the `(allow file-write-data (literal "<marker>"))` line appears before the final never block; the final never `file-write*`/`file-read*` deny block is still the last rule (`V37`). This replaces the roadmap's "every deny precedes every allow", which would contradict `V37`'s never block after every allow (Open question 4).
  2. No `door` in the policy (doors off, bwrap): the profile is byte-identical to `f432068`'s for the same policy.
  3. The boxed env has `PATH` starting with the shim dir and `PI_GUARD_RUN` set; `stripEnv` still applies.
  4. Real `sandbox-exec` (darwin): with the profile, a boxed `nc -U <socket>` connects; `nc -U` to another socket in the same folder fails with EPERM; a boxed `touch <socket dir>/x` and `rm <socket>` fail; a boxed `<client> --version` runs; a boxed write to the marker of another run fails.
- [ ] **Step 2: Implement** as in Files. The marker is created (empty file, `0600`) by `startBox` before the run and removed in `finishBox`; a missing marker makes `sandbox_check` deny (prototype 1), which fails closed.
- [ ] **Step 3: Run:** `bunx tsc --noEmit && bun test test/box-seatbelt.test.ts test/box-extension.test.ts test/box-policy.test.ts`.
- [ ] **Step 4: Commit** `T23 P2.1: door socket and run marker in the box profile, door allow after the network denies (I.door, V37)`.

### Task 3: The pure door verdict and the helper

**Files:** create `src/door/verdict.ts`, `src/door/ps.ts`, `src/door/programs.ts`; modify `src/boundary.ts` (`Crossing` gains `{ kind: "builtin"; program; args }` with `KEEP.builtin = { card: "session", standing: true }`, used from P2.2; `helper` keyed `helper`); tests new `test/door-verdict.test.ts`, `test/door-ps.test.ts`.

- [ ] **Step 1: Failing tests.**
  1. (`I.door`) `doorVerdict` refuses: an unknown run; a program not found on the host `PATH`; a program whose resolved path is inside a boundary folder, scratch or a cache (the box could write it); every name in `REFUSED_DOOR` (shells `SHELLS` from `src/parse.ts:109`, interpreters `INTERPRETERS` `:112`, wrappers `PLAIN_WRAPPERS` `:128` plus `env`, `sudo`, `doas`, `xargs`, `find`, `open`, `launchctl`, `script`, `watch`, `screen`, `tmux`, `sandbox-exec`, `pi`, `guard-door`; build tools and runners `make`, `cmake`, `ninja`, `cargo`, `go`, `npm`, `npx`, `pnpm`, `yarn`, `bunx`, `uv`, `uvx`, `pip`, `pipx`, `poetry`, `gradle`, `mvn`, `xcodebuild`, `swift`, `just`, `rake`, `bazel`), also by absolute path and by a link to one; a relative path argument (`.`, `..`, `./x`, `../x`, `~x`, or a non-absolute word naming an existing path under the caller's cwd); an argument at or under a guard path or a never-list entry; `serviceKind(...) === "start"` (`src/admit.ts:157`).
  2. (`V19`) every verdict that is not `refuse` is `card` or `run` with an `answer` in scope; there is no `run` without one.
  3. (`V17`) hard-deny and a saved deny rule on the argv → `refuse` with the rule named; a saved allow rule does not turn `card` into `run` (Open question 8).
  4. Monitor: a session marked by a secret read gives `card` even with a session answer (P2.2 adds machines).
  5. Helper (`ps`, `pgrep`): `helperCommand()` is the same fixed argv whatever the call's args (`/bin/ps -axww -o pid=,ppid=,pgid=,user=,stat=,etime=,command=`); `pgrepFilter(args, rows)` handles `-f`, `-l`, `-x`, `-i`, `-u <user>` and a plain pattern, and refuses `-signal`-style `pkill` forms (not a helper); `psView(args, rows)` handles `-p <pid>`, `-o <cols>` over the fixed columns and `aux`/`-ef` shapes, otherwise prints the fixed table and one stderr line saying the args were not applied.
- [ ] **Step 2: Implement.**

```ts
// src/door/verdict.ts
export type DoorKind = "helper" | "builtin" | "plain";
export interface DoorCall { run: string; pid: number; cwd: string; argv: string[] }
export interface DoorCtx { env: Env; boundary: Boundary; rules: Rule[]; marked: boolean; hostPath: string[]; answers: ReadonlyMap<string, "once" | "session">; refused: ReadonlySet<string>; inflight: ReadonlySet<string>; resolve: (prog: string) => string | undefined }
export type DoorVerdict =
	| { kind: "refuse"; why: string }                                  // V38 text
	| { kind: "card"; door: DoorKind; key: string; program: string; argv: string[] }
	| { kind: "run"; door: DoorKind; key: string; program: string; argv: string[]; answer: "once" | "session" | "machine" | "local" };
export function doorVerdict(call: DoorCall, ctx: DoorCtx): DoorVerdict
```
Keys come from `crossingKey` with the resolved absolute program (`door:["/opt/homebrew/bin/herdr","pane","list"]`). P2.1 serves only `ps` and `pgrep` (door kind `helper`, `KEEP.helper` once); any other program gets `refuse` "no door for <program> yet" until P2.2 and P2.3.
- [ ] **Step 3: Run:** `bunx tsc --noEmit && bun test test/door-verdict.test.ts test/door-ps.test.ts test/boundary.test.ts`.
- [ ] **Step 4: Commit** `T23 P2.1: pure door verdict, refused door programs, fixed process-list helper (I.door, V19, V23)`.

### Task 4: Door server and card in the extension

**Files:** create `src/door/server.ts` (`DoorServer`: spawns the relay, parses its lines, runs `doorVerdict`, asks, spawns the program per D8, streams frames back), `src/door/served.ts` (`doorServed`), `src/ui.ts` (`doorCardModel`, `doorCardScreen`; helper card text: "pi-guard lists every process on this machine for the box; the output shows other programs' arguments"), `src/log.ts` (card `kind`; a `door` field on the run's entry: `{ program, args, answer, exit, ms }`), `src/box/boxable.ts` (`outsideReason` skips served commands, D5), `src/boundary.ts` (`Boundary.doors`), `extensions/guard.ts` (`session_start`: build, start the server, fill `boundary.doors`; `session_shutdown` and reset: stop it; run map for D7; `boundaryLines`); tests new `test/door-socket.test.ts`, new `test/door-caller.test.ts`, `test/box-extension.test.ts`, `test/ui.test.ts`, `test/route.test.ts`.

- [ ] **Step 1: Failing tests** (fake relay over a pipe pair unless stated):
  1. A boxed `ps aux | grep tart` (seatbelt fake, doors ready) routes `box`, not `legacy`; with bwrap, with doors off, paused, or box off it routes as at `f432068` (`host-only` card).
  2. A helper call opens one card (`kind: "helper"`) naming the fixed command; "Once" runs it and the frames reach the client; "No" refuses and a second helper call in the session gets no card and is refused (`V33`).
  3. Card timeout (fake clock): the client gets the waiting line and exit 75; the `wall-card` entry says `waiting`; the next call asks again.
  4. The call ends (or `ctx.signal` aborts) while its door card is open: the card closes, nothing runs, nothing is granted.
  5. Two door calls from one batch: cards queue, never two open; a door card and a P1.3 wall card queue in the same chain.
  6. No UI: refused with a `V38` line naming the door program and that a person is needed.
  7. A run id not in flight, and one from a previous generation: refused, no card.
  8. `/guard boundary` and the start notice list `doors: process list (helper)`, `doors: process list (helper): starting` while the build runs (the status refreshes when the relay is ready; as built, review F13a), or `doors: off (<why>)` (`V36`); the prompt guideline names `guard-door <program> <args>`.
  9. `test/door-caller.test.ts` (darwin, real build): the relay refuses `nc -U` from this unboxed test process; refuses a process boxed with another session's profile (other marker home); refuses a boxed process that names another run's id; accepts the right run. Each refusal reaches pi-guard as nothing (no line on the relay's stdout).
  10. The relay exits within 1 s when its stdin closes, and the socket file is gone.
- [ ] **Step 2: Implement.** `session_start` starts `buildDoor` without awaiting it; when it resolves, the server starts and `sessionBoundary` is rebuilt (doors ready from then on; calls routed before that keep the `f432068` route). `boxGate`/`routeOf` get `doors` through `RouteCtx`. As built (review F13, not held): the run map entry is added in `boxRun` after `startBox` returns the run id (`extensions/guard.ts:1661`), and removed, with `abortRun` closing its open door cards, at the start of `tool_result` before `finishBox` (`:1250`), in `tool_execution_end` (`:1218`), and with every other entry by `stopDoors` at `session_shutdown` and on a session reset. `doorPlaces` takes `physical(env.home)` (`src/door/places.ts:40`).
- [ ] **Step 3: Run:** `bunx tsc --noEmit && bun test test/door-socket.test.ts test/door-caller.test.ts test/box-extension.test.ts test/ui.test.ts test/route.test.ts test/log.test.ts`.
- [ ] **Step 4: Commit** `T23 P2.1: door server, helper card from the socket message, ps and pgrep through the helper (I.door, V19, V27, V34, V36, V38)`.

### Task 5: Harness, perf bench, proof duty

**Files:** create `bench/door-harness.ts`, fill `bench/door-rtt.ts`; `test/props.test.ts`, `test/z3.test.ts`, `test/z3/encode.ts`, `src/rules-z3.md`, `proofs/Decide.dfy`, `test/dafny/model.ts`, `proofs/README.md`.

- [ ] **Step 1: Harness** `bun bench/door-harness.ts [--only <name>]`: scenarios `helper-once`, `unboxed-refused` (`nc -U` from the harness itself), `other-session-refused`, `other-run-refused`, `no-compiler` (fake `xcode-select` failing: doors off, route as base), `relay-eof`. Prints `<name> pass|fail <detail>`; exits non-zero on any fail.
- [ ] **Step 2: Perf bench** `bun bench/door-rtt.ts`: 40 boxed calls of the client against a door that answers `once` from a scripted answerer for a trivial program (`/usr/bin/true` allowed only in the bench's fake verdict), prints min/median/max round trip (client start to exit, minus a boxed `/usr/bin/true` baseline). Gate: median < 10 ms (roadmap, proposed; the prototype measured 2.4 ms).
- [ ] **Step 3: Props.** (`I.door`) for generated argv (fast-check over `REFUSED_DOOR`, random words, relative and absolute paths): no refused program, relative path or never-list argument ever gets `card` or `run`; (`V19`) every `run` carries an answer in scope.
- [ ] **Step 4: Z3.** "I.door (SPEC-boundary): no door call Z3 finds runs a refused program or runs without an answer" over a standalone encoding of `doorVerdict`'s order (program class, argument class, answer present).
- [ ] **Step 5: Dafny.** `datatype DoorVerdict`, `function DoorVerdict(...)` mirroring the TS order; lemmas `DoorNeedsMember` (not member ⇒ Refuse), `NoShellDoor` (refused class ⇒ Refuse), `DoorOwed` (Run ⇒ answer present). Add `doorVerdict` to the `test/dafny/model.ts` differential. Oma recipe. Expected Decide = 47 + 3 = 50, 0 errors; update `proofs/README.md`.
- [ ] **Step 6: Run:** `bunx tsc --noEmit && bun test test/props.test.ts test/z3.test.ts test/dafny.test.ts test/door-verdict.test.ts && bun bench/door-harness.ts && bun bench/door-rtt.ts`.
- [ ] **Step 7: Commit** `T23 P2.1: door harness and round-trip bench, door props, Z3 and Dafny lemmas (I.door, V19)`.

### Task 5b (P2.1 review fixes)

Gemini review round 1 findings that need changes in the committed P2.1 code (`f970843..c53884c`). Lands after Task 5 and before Task 6, so Task 6's `V17` table and the Codex review cover it, and before Task 10: P2.2 runs real programs at doors, where items 3, 4 and 5 start to matter. Each item is a tightening vs `aeb7e07` or no change in authority; none loosens.

**Files:** `door/guard-door.c`, `src/door/server.ts`, `src/door/programs.ts`, `src/door/verdict.ts`, `src/door/places.ts`, `src/box/policy.ts`, `src/box/walls.ts`, `src/box/seatbelt.ts`; tests `test/door-verdict.test.ts`, `test/props.test.ts`, `test/box-policy.test.ts`, `test/box-seatbelt.test.ts`, `test/door-caller.test.ts`, `test/door-socket.test.ts`, `bench/door-harness.ts`.

1. **Marker root (F3).** `~/.local/state/pi-guard-run` (`MARKER_HOME_REL`, `src/door/places.ts:15`) joins a door-private list that `containsNever` (`src/box/policy.ts:149`), `neverListEntry` (`:125`, as "never written") and `personOnly` (`:169`) read, but not `neverWrittenEntries` (`:88-90`), which feeds `buildPolicy`'s `never` (`:354`) and the final never block. So no wall card offers it or a folder under it, `edit`/`write` there are refused, and the marker allow still wins. `seatbeltProfile` adds `(deny file-read* (subpath "<marker root>"))`, and `(deny file-write* (subpath "<marker root>"))` just before the marker's `(allow file-write-data (literal ...))`. Tightening. Tests: `test/box-policy.test.ts`: `ungrantable` and `containsNever` hold for the marker root and `<root>/<any session8>`, and the marker root is not in `policy.never`; `test/box-seatbelt.test.ts` (real `sandbox-exec`): a boxed `ls <marker root>` and a read of another run's probe fail, while `test/door-caller.test.ts` still accepts the right run.
2. **Refused door programs (F7).** Add to `src/door/programs.ts`: `arch`, `caffeinate`, `xcrun`, `taskpolicy`, `security`, `su`, `login`, `awk`, `gawk`, `nawk`, `expect`, `tclsh`, `wish`, `sqlite3`, `lua`, `vi`, `vim`, `nvim`, `emacs`, `nano`, `less`, `more`, `man`, `kill`, `pkill`, `killall`, `pnpx`, `twine`, `vsce`; the `EXEC_DENIED` basenames (`src/box/seatbelt.ts:32`); and `PROJECT_CODE` (`src/box/boxable.ts:86`) minus the built-in door programs (`git`), because `refusedName` comes before `served` (`src/door/verdict.ts:92`) and would refuse git at its own door. Versioned names already fold to their family (`programs.ts:22-25`: `python3.12`, `perl5.34`, `pip3`; not held). In P2.1 only `ps`/`pgrep` are served, so the gap opens at P2.3. Tightening. Tests: `test/door-verdict.test.ts` refuses each new name by name, by absolute path and through a link, and `git` is not refused by name; `test/props.test.ts` draws from the widened list.
3. **Argument values and secret names (F6, P2.1 part).** `doorFacts` (`src/door/verdict.ts:108-124`) checks the value of `--x=v` only when `v` is absolute. It also checks a short-flag cluster's tail (`-f/abs`, `-f~/x`), `file://` URLs and `--x=~/...`, and refuses an argument whose `spellings()` meet `isSecretPath` (project `.env` included). Latent in P2.1, since the helper gives no argument to a program; live from P2.2. Tightening. Tests: `test/door-verdict.test.ts` cases for each form; `test/props.test.ts`: generated argv hiding a guard, never or secret path in these forms never gets `card` or `run`.
4. **Started frame (F8c).** `DoorServer` sends `<id> s` once a call is answered (or runs on an answer in scope), before the program starts. The relay already passes any frame type and closes only on `x`/`l` (`door/guard-door.c:256-271`). On `s` the client (`:401-444`) stops its between-frame timeout and waits for `x` or a hang-up. Before `s` the wait is unchanged (card timeout + 10 s, exit 75). No change in authority. Tests: `test/door-socket.test.ts` (fake relay): a program silent for longer than `waitMs` after Once ends with its own exit code, not 75; harness scenario `quiet-long-run` (real client, `waitMs` 200 ms, helper stub sleeping 1 s).
5. **Idle connections and stalled readers (F8b).** In the relay, a connection that has not sent its request line within 2 s is closed without a line, and each peer pid gets at most 8 unasked connections. Socket writes go non-blocking with a per-connection queue (cap 8 MiB); a full queue closes the connection and tells pi-guard `gone`. Today a write blocks up to the 5 s `SO_SNDTIMEO` (`:346-347`, `:266`) and an idle connect holds one of 64 slots indefinitely (`:49`). No change in authority. Tests: `test/door-caller.test.ts` (darwin, real build): with 64 idle connects open, a member call still gets its frames within 3 s; a member client that stops reading delays another member call by under 100 ms. Pin for F8a (not held): a boxed caller whose cwd holds `"`, `\` and a newline reaches pi-guard as one line with the cwd intact.
6. **Peer identity (F8d).** At accept time the relay reads `LOCAL_PEERTOKEN`. It checks membership with `sandbox_check_by_audit_token` when `guard-door --probe` finds that symbol at start (`dlsym`; private API, Open question 24). Otherwise it keeps `LOCAL_PEERPID` (`:191`) and refuses when the pid's start time (`PROC_PIDTBSDINFO`) read at accept differs from the one read at request time. Tightening. Tests: `test/door-caller.test.ts`: a client that connects, writes its line and exits before the relay reads it is refused (no line on the relay's stdout), under both checks (`guard-door --probe` prints which is in use). This may already pass at `c53884c`, because `sandbox_check` on a dead pid fails. It pins the behaviour but does not prove the token fix. The fix's evidence is the probe result and the code review.

- [ ] **Step 1: Failing tests** as listed per item.
- [ ] **Step 2: Implement** items 1-6. The door verdict's order and facts do not change (items 2 and 3 change what feeds `refusedName` and `badArg`), so the Z3 encoding and `Decide.DoorVerdict` stay as they are. No `.dfy` edit is needed, so no oma run.
- [ ] **Step 3: Run:** `bunx tsc --noEmit && bun test test/door-verdict.test.ts test/props.test.ts test/box-policy.test.ts test/box-seatbelt.test.ts test/door-caller.test.ts test/door-socket.test.ts test/door-build.test.ts && bun bench/door-harness.ts`.
- [ ] **Step 4: Commit** `T23 P2.1: review fixes: marker root never offered, wider refused door programs, argument values, started frame, idle and peer checks (I.door, I.never, V37, V38)`.

### Task 6: P2.1 V17 table, live, perf, review

- [ ] **Step 1: V17 table** in the PR's last commit body:

| `aeb7e07` behaviour | After P2.1 | Give-up / reason | Check |
|---|---|---|---|
| `ps`/`pgrep` call: `hostOnly` card, then the whole command text on the host | boxed; the `ps`/`pgrep` part asks at the helper door, the rest stays in the box | tightening (box ⊂ host; the helper runs a fixed command) | Task 4 tests 1, 2 |
| saved allow rule for `ps`: no card until a boxed run in the session (follow-the-box) | helper card every call (once) | tightening | Task 3 test 3 |
| doors off, bwrap, paused | unchanged | none | Task 4 test 1 |
| a wall card could offer `~/.local/state/pi-guard-run/...` (a plain folder then) | never offered; the box cannot read it | tightening | Task 5b item 1 |
| (none: no door ran a program with arguments) | a door argument naming a never, guard or secret path in any flag form is refused | tightening | Task 5b item 3 |

- [ ] **Step 2: Full suite** `bunx tsc --noEmit && bun test test && BASE_ALL=1 bun test test/decide-base.test.ts` (`MOVED = {}`).
- [ ] **Step 3: Live.** Branch build, fresh clone: ask "is any tart process running?". Pass: `pg | jq -s '[.[]|select(.type=="wall-card")|.cards[]|select(.kind=="helper")]|length'` is 1, the agent's answer quotes the helper's output, and the call's entry has a `door` field. From an outside terminal, `nc -U ~/.local/state/pi-guard/s/<session8>.sock < /dev/null` prints the refusal and pi shows no card. Fallback when pi cannot run: `bun bench/door-harness.ts` (`helper-once`, `unboxed-refused`), recorded as the evidence.
- [ ] **Step 4: Perf.** `bun bench/door-rtt.ts` median < 10 ms (proposed). `bun bench/session-start.ts . --doors` cold (empty `bin/`) and warm vs Task 0: warm fails above base + 20 ms p50 (proposed); cold is off the critical path (the build is not awaited), record its time.
- [ ] **Step 5: Outside review (Codex)**, focus list above; fix and commit. Last commit names `(P2.1)`.

---

## P2.5 /guard admit and the admit list in settings

Depends on P1.1. Lands `I.admit` (list in settings, role, refusal names the command), `V23`, `V31`, `V36` (admitted tools in the view), `V38` (a refused tool names `/guard admit <tool>`). The write itself is refused (Override 5), so give-up 6 does not land yet: no source edit is removed, and nothing a person could not admit before becomes admitted.

Between PRs: none.

Review focus (Gemini): every `sourceInfo` fact still has to match; the built-in default admits the real Mac and oma pi-better-sandbox fixtures exactly as `ATTESTED` did; no tool call, file tool or card can change an entry; `/guard admit` writes nothing; old builds load with an `admit` key present.

### Task 7: The admit list read from settings

**Files:** modify `src/admit.ts` (`ATTESTED` becomes `DEFAULT_ADMIT`, merged at read time; entries gain `role`), `src/store.ts` (`settings.admit` parsed from the `admit` key of `~/.pi/agent/pi-guard.json`, `:433-485`), `extensions/guard.ts` (`tool_call` admission `:1236` passes the list); tests `test/admit.test.ts`, `test/store.test.ts`, `test/extension.test.ts`.

- [ ] **Step 1: Failing tests.**
  1. (`V31`) No `admit` key: `admitTool` gives the same result as at `f432068` for every fixture in `test/admit.test.ts`, the real Mac and oma pi-better-sandbox fixtures included (`B24` does not recur). Migration is a merge at read time, never a file write (Open question 11).
  2. With `ADMIT_READS_SETTINGS = true` (tests set it through the function argument, both values tested): an `admit` entry `{ tool: "ask_user", source, scope, origin, path, role: "plain" }` admits `ask_user` only when every fact matches; any one fact differing → refused as unknown. With the default `false`: the `admit` key is parsed (warnings shown) but not used, and `ask_user` stays refused (`V31`: an entry changes only by `/guard admit`, never by a file write; Open question 10).
  3. Role `gated` for a tool named `bash`, `edit` or `write`: the same decide, gate, box and record path as the built-in (`V31`); role `gated` for any other name → the entry is skipped with a warning (no gated role exists for it). Role `plain` for `bash`, `edit` or `write`, and any entry for `job_run`, → skipped with a warning by the settings parser and never matched by `admitTool` (review F4; as built in `src/admit.ts:75-79`, `roleRefusal`).
  4. A malformed entry (bad regex, missing fact, unknown role): skipped with a warning; the others load.
  5. `job_run` stays refused whatever the list says (`V23`).
  6. The refusal reason ends with `; to admit it after you look at it: /guard admit <tool>` (`V38`), except for `job_run` (refused by name) and a call with no tool identity from pi (review F12c; as built, `src/admit.ts:173-182`).
  7. `edit`/`write` of `~/.pi/agent/pi-guard.json` and a boxed write there are refused (already: guard path and hidden `.pi`; assert it for this file).
  8. `aeb7e07` and `f432068` load with an `admit` key present and ignore it (extend `test/fixtures/old-build-load.ts`). They warn `unknown key "admit" ignored` once; `test/standing.test.ts` allows exactly that warning and nothing else changes, and it is in Step 3's run (review F12a; as built, `test/standing.test.ts:129-135`).
- [ ] **Step 2: Implement.**

```ts
export interface AdmitEntry { tool: string; pkg?: string; source: RegExp; scope: "user" | "temporary"; origin: "package" | "top-level"; path: string; /* review F12b: pi -e tools are temporary/top-level (7f21bf5); project scope stays refused */ role: "plain" | "gated"; refuse?: Readonly<Record<string, string>> }
export const DEFAULT_ADMIT: readonly AdmitEntry[]   // today's pi-better-sandbox entry, one AdmitEntry per tool
/** Open question 10: false follows V31 (entries change only by /guard admit); true reads hand-edited entries (owner overrule). Same pattern as OUTSIDE_ROOT_KEEPS_CARD. */
export const ADMIT_READS_SETTINGS = false;
export function admitList(settings: readonly AdmitEntry[] | undefined, agentDir: string, readSettings = ADMIT_READS_SETTINGS): readonly AdmitEntry[]
export function admitTool(name: string, info: ToolIdentity | undefined, list: readonly AdmitEntry[]): Admission
```
`path` in a settings entry may be absolute or relative to the agent dir; compared after `path.resolve`.
- [ ] **Step 3: Run:** `bunx tsc --noEmit && bun test test/admit.test.ts test/store.test.ts test/extension.test.ts test/standing.test.ts`. `admitTool`'s new third argument changes `test/admit.test.ts`, which is updated in the same commit (review F12c).
- [ ] **Step 4: Commit** `T23 P2.5: admit list read from settings, built-in default for pi-better-sandbox, refusal names /guard admit (I.admit, V31, V38)`.

### Task 8: `/guard admit` shows the facts; the write waits for a confirm

**Files:** modify `extensions/guard.ts` (the `/guard` command, `description`), `src/ui.ts` (`admitLines`), `src/boundary.ts` (`Boundary.tools` filled from the list), tests `test/extension.test.ts`, `test/ui.test.ts`, `test/boundary.test.ts`.

- [ ] **Step 1: Failing tests.**
  1. `/guard admit ask_user` (fixture registry with a pi-ask-user tool): notifies the facts pi records (`source`, `scope`, `origin`, `path`), the code path, the two roles and what each means, the settings entry it would write, and `/guard admit ask_user is not available yet: needs a confirm step typed input cannot pass. Nothing was written.` The settings file is unchanged (byte compare).
  2. `/guard admit` with no name lists the admitted tools and their roles.
  3. A name pi's registry does not know: "no tool named <x> is loaded".
  4. `/guard boundary` and the start notice list admitted tools under "tools outside the box" (`V36`).
- [ ] **Step 2: Implement** as in Files.
- [ ] **Step 3: Run:** `bunx tsc --noEmit && bun test test/extension.test.ts test/ui.test.ts test/boundary.test.ts`.
- [ ] **Step 4: Commit** `T23 P2.5: /guard admit shows the facts and roles, writes nothing yet; admitted tools in the view (I.admit, V36)`.

### Task 9: Proof duty, live, perf, review

- [ ] **Step 1: Props.** (`V31`) for generated identities and entry lists: admitted or gated only when every fact matches an entry; a list change never makes `job_run` or a non-matching tool admitted.
- [ ] **Step 2: Dafny.** `AdmitTool` (`proofs/Decide.dfy:305`) takes a list of entries with a role; `NotReviewedRefused` and `AttestedOnlyInRole` restated over the list; new lemma `PlainNeverGated` (a plain-role entry never gives `Gated`, and a gated role only for `GATED` names). `AdmitTool` was not in `test/dafny/model.ts` or `test/dafny.test.ts` at `326e20d` (review F16b): add its marshalling and a differential test there (done in `64bdcd8`). `NotReviewedRefused` gains `ensures t.name in GATED ==> AdmitTool(t) != Admitted` over the list, and `job_run` is never admitted whatever the list holds (review F4). Oma recipe after rebase onto P2.1 (Override 2). Expected Decide = (count after P2.1) + 1.
- [ ] **Step 3: Live.** Back up `~/.pi/agent/pi-guard.json`. `pi -ne -e <worktree>/pi-guard -e /Users/noomz/Projects/Opensources/pi-ask-user`, ask the agent to use `ask_user`. Pass: refused, and the tool result names `/guard admit ask_user`. `/guard admit ask_user`: the facts and the "not available yet" line; `diff` the settings file against the backup: none. Owner-run, only if the owner turns `ADMIT_READS_SETTINGS` on (Open question 10): with a hand-added `admit` entry, `ask_user` shows its question. Restore the backup. Fallback without pi: the Task 7 and 8 tests over a fixture registry.
- [ ] **Step 4: Perf.** `tool_call` p50 of an admitted reader vs Task 0: fails above base + 1 ms (proposed).
- [ ] **Step 5: Full suite**, then **outside review (Gemini)**; fix and commit. Last commit names `(P2.5)`.

---

## P2.2 Built-in doors for ssh and git; a machine in the task

Depends on P2.1. Lands `I.door` (built-in, machine), `I.keep` (built-in call: once, session; machine: session; standing refused), `V19`, `V20` (a machine answer matches that machine only), `V23` (lifetime forms in a remote script refused, machine or not), `V25` (held at built-in doors), `V27` (push card every time), `V34` (ssh and git remotes only at doors on Seatbelt), `V36` (machines in the view). Removes a separate look at each command to an ssh host in the task (give-up 4). The standing machine answer is refused (Override 5).

Between PRs: herdr keeps the `f432068` route until P2.3.

Review focus (Codex): the option check and remote-script expansion give the same verdicts at the door as at `aeb7e07`; push asks every time, whatever answer exists; a marked session asks at every door call; the machine answer covers `ssh <host>` only, never `scp`/`rsync` uploads; the local `git` exec stays in the box; `gitPreflight` still runs before a git door call.

### Task 10: Built-in door verdict

**Files:** create `src/door/builtin.ts`; modify `src/door/verdict.ts` (built-in branch), `src/boundary.ts` (`Boundary.machines`), `src/box/boxable.ts` via `doorServed` (D5); tests new `test/door-builtin.test.ts`, `test/remote.test.ts`, `test/git-review.test.ts`, `test/box-git-preflight.test.ts`.

- [ ] **Step 1: Failing tests.**
  1. (`V17`, `V25`) Differential over the `ssh`, `scp`, `rsync` and `git` argv cases of the `test/remote.test.ts` corpus. Programs that are not built-in doors (`mosh`, `docker`, `kubectl`, `gcloud`, `aws`, `vagrant`) are out of scope (review F11c). `builtinVerdict` on the expanded argv refuses wherever `aeb7e07`'s decision was `deny`, and asks wherever it asked, except the listed tightenings. Each tightening has an expected `refuse` and `V38` text: ssh with a script on stdin (`INCIDENT`, `test/remote.test.ts:13`; the door's stdin is closed, D8; Open question 22); an ssh, scp or rsync option off the item 9 allowlist (`ssh -o ProxyCommand=...`, `:37`); a relative local operand (item 8, `:137`). Nowhere does it run without an answer where `aeb7e07` asked. The checks are called where they live: `sshConfig`'s `ssh -G` (`src/sandbox.ts:51`), only after the item 9 allowlist passes; `sandboxCoverage` (`src/sandbox.ts:160`); `remoteScript`/`expandRemote` (`src/remote.ts:126`, `:158`; review F16a); the full decide on the argv text, so a remote script meets `hardDenyBash(r.script, r.parsed, REMOTE_ENV)` and host-scoped deny rules as at `src/decide.ts:255` (review F2b); and `reviewTarget`/`pushSummary` (`src/git-review.ts:18`, `:210`).
  2. (`V23`) A lifetime form in a remote script (`ssh h 'nohup x &'`, `setsid`, `disown`) is refused, with or without a machine answer. A remote script that `expandRemote` cannot expand (`$VAR`, `$(...)`, a redirection, backticks; it returns `undefined`) gets `card` on every call, and no machine answer covers it (review F2c; tightening).
  3. (`V20`) A machine answer for `omarchy-ts` covers `ssh omarchy-ts <cmd>` (any remote command the option check and expansion pass) and nothing else: not `ssh other`, not `ssh -o ProxyCommand=... omarchy-ts` (the option check still refuses), not `scp /abs/README.md omarchy-ts:/tmp/` (uploads ask; an absolute operand, since item 8 refuses relative ones, review F11b), not `rsync` either way (Open question 12).
  4. (`V27`) `git push` gives `card` with a `push` key after any session or machine answer.
  5. Marked session: `ssh` to a machine in the task gives `card`.
  6. `gitIsLocal` runs first in the git branch, before D6 steps 5, 7 and 8 (review F11a). `git status`, `git diff src/a.ts`, a long `git commit -m ...` and every other local subcommand give `run` with `answer: "local"` and the absolute host git path, in a marked session too, because the exec stays in the box. The branch classifies its own operands: a remote name or refspec (`origin`, `main`) is never read as a relative path, and `relativeArg`'s exists-under-cwd test (`src/door/verdict.ts:63-67`) does not apply to git.
     Refused at the git door, local or not (review F1; tightening vs `aeb7e07`, which asked): a global `-c`, `--config-env`, `--exec-path`, `--git-dir`, `--work-tree`, `--upload-pack`/`-u`, `--receive-pack` or `--exec`; an `ext::` or `fd::` URL; an alias; and a `-C` or real cwd outside a session boundary folder (scratch, `/tmp` and caches can hold a `.git` the box planted).
     Host git at the door runs with `-c core.fsmonitor=false -c protocol.ext.allow=never`. The call is refused when `git config --show-origin` lists a code-bearing key from a file the box can write: `core.sshCommand`, `core.fsmonitor`, `core.hooksPath`, `core.gitProxy`, `remote.*.uploadpack`, `remote.*.receivepack`, `url.*.insteadOf`, `filter.*`, `include.path` or `includeIf.*`.
     `git fetch`, `ls-remote` and `push` give the built-in branch. `git pull`, `clone` and `submodule update` are not door-served in P2.2. They keep the `f432068` route (a legacy card; `gitPreflight` already sends `pull` and `submodule` there through `UNLISTABLE`, `src/box/git-preflight.ts:15`, `:55`, called before `startBox` at `extensions/guard.ts:1637`), and the V17 table lists them as unchanged (Open question 21, owner). If one of them still reaches the git shim from inside the box (a call inside `bash ./run.sh`, or a form `gitPreflight`'s parser does not flag), the door refuses it, with any global flags, and gives a `V38` line telling the agent to run it as its own command. The door never runs a host merge, checkout or hook for it (tightening).
  7. A sandbox pin (`settings.sandboxes`) is not a machine answer (review F5; Open question 8 changed). A door call to a pinned host runs without a card only where `aeb7e07`'s `sandboxCoverage` would have run it without one: `src/sandbox.ts:160`, with its `sandboxCommand` subset (`:87`) and copy checks (`:133`, `:144`). The call is checked on the argv through a per-argv helper factored out of `sandbox.ts`. Every other call to that host (`ssh pin 'curl x | sh'`, `ssh pin 'python3 -c ...'`) gets the built-in card. No change in authority vs `aeb7e07`. The earlier text widened it, and that widening is refused.
  8. `scp`/`rsync`: a relative local operand is refused. `rsync` with no remote operand (no `host:` and no `rsync://`) and none of `-e`, `--rsh` or `--rsync-path` gives `run` with `local` (review F11d).
     An upload source is refused when it, or anything under it with `-r` or `-a`, is a symlink leaving the boundary folders, a secret name (`isSecretPath`) or a never-list entry. `-L`, `--copy-links` and `--copy-unsafe-links` are refused.
     A download target must be `physical()` inside a boundary folder and must not be a protected path (`protectedRel`, `gitControlPaths`, `personOnly`) or a symlink (review F6c, F6d; tightening).
  9. ssh option allowlist, checked before any `ssh -G` (review F2a, F2d; tightening): refused are `-F`, `-E`, `-S`, `-L`, `-R`, `-D`, `-W`, `-J` and `-A`, any `-o` key other than `BatchMode`, `ConnectTimeout`, `ServerAliveInterval`, `ServerAliveCountMax`, `StrictHostKeyChecking` and `LogLevel`, and also `scp -S`/`-F`/`-o` and `rsync -e`/`--rsh`/`--rsync-path`.
  10. Provenance (`SPEC-boundary.md` `§C`; review F14b): a built-in card says so when its host or repo URL came from third-party text (`monitor.cameFrom`), as the host card does.
  11. Review P2.2 (Codex, owner decision 2026-12-20; fixed at `8b18006`..`1a73676`). Items 1, 3, 6, 8 and 9 changed:
     - Item 8 replaced: `scp` and `rsync` are not door-served and get no shim. On Seatbelt a call to another machine keeps `aeb7e07`'s route (`outsideReason` `remote`, the legacy host card); a boxed `scp` or `rsync` is the real one, in the box. One that still reaches the door runs `local` when it copies locally, else is refused with a `V38` line to run it as its own command. Upload and download operand checks are deleted (review F6, F7, F8). A staged departure from `V34` the owner approved; the spec note comes from the main thread.
     - Item 6: git's `-c`/pack-option denylist and `CODE_KEY` are replaced by allowlists: exact long options and short letters per subcommand (`fetch`, `ls-remote`, `push`; `push -u` is `--set-upstream`); only `-C` and `--no-pager` as globals of a remote call; a config key from any file (read under the door's own setup, so only repo files) must be on `gitKeyAllowed`. `-C` is resolved once, each step from the real folder before it, no `..` (F3). An exact-call git key adds `where`: real folder, common git dir, every remote URL (F11).
     - Item 9: the ssh short options are an allowlist (flags `46CqvTtnaxk`; values `o p l i`); every `-i` value, separate or attached, is checked as typed and as resolved with the full guard, never-list and secret checks (F4, F9).
     - Item 4 widened: a push or publish in an ssh remote script (tags under `REMOTE_ENV`) is a push: key `push`, once only (F12). New fact `mustAsk` (a saved ask rule, provenance) asks before pin, machine and exact-call answers (F14).
     - Item 1: the differential reads `test/fixtures/door-base.json`, written by `test/door-base.gen.ts` from `aeb7e07`'s own extension, with and without a person (F19).
- [ ] **Step 2: Implement.**

```ts
// src/door/builtin.ts
export type BuiltinProgram = "ssh" | "scp" | "rsync" | "git";
export interface BuiltinCtx extends DoorCtx { machines: ReadonlySet<string>; sandboxes: Sandbox[]; preflight: (argv: string[], cwd: string) => Promise<Preflight> }
export function builtinVerdict(call: DoorCall, program: BuiltinProgram, ctx: BuiltinCtx): Promise<DoorVerdict>
export function gitIsLocal(argv: string[]): boolean
```
- [ ] **Step 3: Run:** `bunx tsc --noEmit && bun test test/door-builtin.test.ts test/remote.test.ts test/git-review.test.ts test/box-git-preflight.test.ts test/door-verdict.test.ts`.
- [ ] **Step 4: Commit** `T23 P2.2: built-in door verdict for ssh, scp, rsync and git with today's checks (I.door, V20, V23, V25, V27)`.

### Task 11: Machine card, shims, routing

**Files:** modify `src/ui.ts` (built-in door card: once, session; ssh adds "put <host> in the task for this session"; push card as today's push review; review P2.2: a git card names its folder), `src/door/server.ts` (built-in env with `SSH_AUTH_SOCK`; git `cwd` = repo; review P2.2: the pre-start choke point), `src/door/places.ts` (shims `ssh`, `git`; review P2.2: no `scp`, `rsync`), `src/box/boxable.ts` (`doorServed` for ssh, scp, rsync, git remote), `extensions/guard.ts` (`/guard keep` lists machines and built-in calls answered "session"; `/guard keep <n>` for one refused with the P1.4 line; session answers written and replayed, test 9), `src/door/places.ts` (an `rsync`/`git` call answered `local` execs in the box), `bench/door-harness.ts` (scenarios `git-push-twice`, `git-status-local`, `ssh-machine`, `scp-upload-asks`, `rsync-local`; review F15b); tests `test/box-extension.test.ts`, `test/ui.test.ts`, `test/route.test.ts`, `test/door-socket.test.ts`.

- [ ] **Step 1: Failing tests.**
  1. `ssh omarchy-ts uname -a` (seatbelt fake, doors ready): routes `box`; one built-in card; "machine for this session" → runs; a second `ssh omarchy-ts uptime` → no card. `/guard boundary` lists `machines: omarchy-ts (session)` (`V36`).
  2. Built-in answer "session" for one exact call: the same argv again → no card; another argv → card.
  3. `git status` in the box: the client gets `local`, execs git in the box (the write wall rules apply), no card.
  4. A command mixing a door program and a network command (`git fetch && curl ...`): `legacy` route (curl needs the network, `T25`).
  5. bwrap, doors off: `ssh`, `git push` route as at `f432068`.
  6. `/guard keep <n>` on a machine item: refused with `not available yet: needs a confirm step typed input cannot pass`, nothing written.
  7. `rsync -a /abs/src/ /abs/build/` boxed: answered `local`, runs in the box, no card (review F11d).
  8. `git pull` and `git submodule update` on Seatbelt with doors ready: the `f432068` route (legacy card), never the door (review F1; Open question 21).
  9. (`I.boundary`, review F14a) A built-in "session" answer and a machine answer are written as session answer entries. On resume they come back only after `replayable()` re-runs today's argv checks on them (a hand-edited entry naming `-o ProxyCommand` or another host is dropped). `/guard keep` lists them (`I.keep`, review F14d).
  10. Review P2.2 (as built): without UI, `routeCtx` passes no doors (the `f432068` route blocks as at `aeb7e07`), a resumed session replays no door answer, and the choke point refuses any run on an earlier answer (F13); an exact-call grant is written on the program's `spawn`, not at the answer (F17); test 7 now checks that `scp`/`rsync` to a machine keep the legacy route and have no shim. Harness: `scp-upload-asks` became `scp-no-door`.
- [ ] **Step 2: Implement** as in Files.
- [ ] **Step 3: Run:** `bunx tsc --noEmit && bun test test/box-extension.test.ts test/ui.test.ts test/route.test.ts test/door-socket.test.ts test/door-builtin.test.ts`.
- [ ] **Step 4: Commit** `T23 P2.2: ssh and git through built-in doors, machine in the task for the session (I.door, V19, V20, V34, give-up 4)`.

### Task 12: Proof duty

- [ ] **Step 1: Props.** (`V20`) a machine answer never covers a call whose host differs or which uploads; (`V27`) every push asks; (`V19`) every door `run` has an answer in scope, `local` only for `gitIsLocal` argv.
- [ ] **Step 2: Z3.** "V20 (SPEC-boundary): a machine answer Z3 finds covers only ssh to that machine" (standalone helper).
- [ ] **Step 3: Dafny.** Lemmas `PushAlwaysAsks`, `MarkedAsksAtDoor`, `MachineOnlyThatMachine`; `DoorVerdict` gains the built-in branch. Oma recipe; Decide + 3; README counts.
- [ ] **Step 4: Run:** `bunx tsc --noEmit && bun test test/props.test.ts test/z3.test.ts test/dafny.test.ts`.
- Review P2.2 F20 (as built): props and Z3 run production `builtinVerdict`/`builtinFacts` against an independent model (`test/door-oracle.ts`: destination, `-l`/`-p`/`-i` retargeting, remote push); a valid push must give a once-only push card. Dafny gained `mustAsk` and lemma `MustAskAsks` (Decide 60); its lemmas stay over the facts.
- [ ] **Step 5: Commit** `T23 P2.2: built-in door props, Z3 and Dafny lemmas (V19, V20, V27)`.

### Task 13: P2.2 V17 table, live, perf, review

- [ ] **Step 1: V17 table** (commit body): ssh to a host, carded at `aeb7e07` → built-in card, or none after a machine answer (give-up 4); scp/rsync → `aeb7e07`'s host card (not door-served, review P2.2; unchanged); push → card every time (none removed); git fetch and ls-remote → built-in card (once, or session for the exact call in that folder and repo); `test/fixtures/door-base.json` shows `aeb7e07` ran `git fetch origin` and `git ls-remote origin` on the host with no card (`allow builtin`), so this is a new question (a tightening; owner item, review P2.2), not the same one; sandbox pin → still no card (unchanged); `git status` → boxed as at `f432068` (unchanged); a relative `scp` operand → refused (tightening); ssh, scp and rsync options off the allowlist, ssh with a script on stdin, git `-c`/`--upload-pack`/`ext::`/an alias/a cwd outside the boundary, and scp/rsync sources that are symlinks leaving the boundary or secrets → refused (tightening, review F1, F2, F6); `git pull`, `clone`, `submodule update` → `f432068` route (unchanged, Open question 21); sandbox pin → no card only for what `sandboxCoverage` let through at `aeb7e07` (unchanged, review F5).
- [ ] **Step 2: Full suite** with `BASE_ALL=1` (`MOVED = {}`).
- [ ] **Step 3: Live, owner-run (keys; decision 5 marks ssh, scp and push owner-run).** `ssh omarchy-ts uname -a` twice, answered "machine for this session". Pass: one card. `scp "$PWD/README.md" omarchy-ts:/tmp/`. Pass: a card (review F11b). `git push` twice to a local bare remote (`git init --bare /tmp/pg-live/bare.git`, added as a remote in the clone). Pass: two cards. Fallback evidence (implementer runs it): harness scenarios `git-push-twice` (local bare remote, two cards from the scripted answerer), `git-status-local`, `ssh-machine` (a fake `ssh` on the host `PATH` of the harness that prints its argv; one card, then none), `scp-upload-asks`.
- [ ] **Step 4: Perf.** `ssh omarchy-ts true` wall time, 10 runs, owner-run: fails above base + 50 ms median (proposed). Not owner-run: boxed `git status` in the clone through the shim, 20 runs vs base boxed `git status`: fails above base + 10 ms median (proposed).
- [ ] **Step 5: Outside review (Codex)**; fix and commit. Last commit names `(P2.2)`.

---

## P2.3 Plain doors

Depends on P2.1 (and P2.2 for the stacked files). Lands `I.door` (plain), `I.budget` (door calls, provisional numbers), `I.keep` (plain call: once; standing refused), `V19`, `V23` (refused door programs, `serviceKind` start), `V36` (plain door programs in the view), `V25` (plain door: the card says pi-guard cannot know what the program runs), `V27`, `V33` (one answer per exact call), `V34` (host programs only at doors on Seatbelt), `V38`. Ends the herdr dead end (`B25`). Removes `V25`'s check at a plain door (give-up 7). A standing exact call is refused (Override 5).

Between PRs: a socket wall keeps the `f432068` route until P2.4.

Review focus (Gemini): every plain door call asks once (no session answer); the card shows the argv as it will run; an over-budget call is refused with no card; shells, interpreters, build tools and wrappers never reach a door; `herdr pane send-text`/`send-keys`/`run` aimed at pi's own pane is refused; herdr's `hostOnly`/`herdrKind` route is untouched on Linux and with doors off.

### Task 14: Budget

**Files:** create `src/budget.ts`; tests new `test/budget.test.ts`.

- [ ] **Step 1: Failing tests.** `fitsBudget(call)` is false when `argBytes(argv) > BUDGET_BYTES`, `argv.length > BUDGET_ARGS` or an arg holds a byte the card cannot show (NUL, other C0 controls except tab and newline, DEL `0x7f`, C1 `0x80`-`0x9f`, and the Unicode BiDi controls `U+202A`-`U+202E` and `U+2066`-`U+2069` that can spoof a card; review F14c); an expanded ssh remote script over `BUDGET_COMMANDS` commands or `BUDGET_PER_PIPELINE` commands in one pipeline is refused at the built-in door (review F14c; tightening); the refusal text names the limit and the measured value, and suggests nothing that changes the call's meaning (`I.budget`). Tests use the constants.
- [ ] **Step 2: Implement.**

```ts
// src/budget.ts — I.budget. Provisional: pending T13 report (~2026-12-23). Names follow src/shadow.ts Measure.
export const BUDGET_COMMANDS = 30;     // Measure.commands; whole-request use is T14's
export const BUDGET_PER_PIPELINE = 10; // Measure.perPipeline; T14
export const BUDGET_BYTES = 4096;      // Measure.bytes: bytes a door card shows (argv joined)
export const BUDGET_ARGS = 64;         // door calls only
export function fitsBudget(argv: readonly string[]): { ok: true } | { ok: false; why: string }
```
At `aeb7e07` every herdr call got a card at any size, so any limit refuses only what was asked before (a tightening, `V17`). The budget applies to door calls only in this step; whole-request cards are `T14` (P2.6, out of scope).
- [ ] **Step 3: Run:** `bunx tsc --noEmit && bun test test/budget.test.ts`.
- [ ] **Step 4: Commit** `T23 P2.3: provisional door-call budget, pending T13 report (I.budget, V27)`.

### Task 15: Plain door verdict, card and shims

**Files:** create `src/door/plain.ts`; modify `src/door/verdict.ts` (plain branch; budget; pi's own pane), `src/ui.ts` (plain door card: the argv as it will run, the resolved program path, "pi-guard does not know what this program does with its arguments", answers No and Once), `src/door/places.ts` (`herdr` shim from session start; a program's shim added after its first Once), `src/box/boxable.ts` (`doorServed` for herdr, D5), `src/boundary.ts` (`Boundary.doors` lists plain door programs), `extensions/guard.ts` (`/guard keep` lists door calls and the helper; `/guard keep <n>` refused with the P1.4 line), `src/door/server.ts` (herdr env, D8), `bench/door-harness.ts` (scenarios `herdr-plain`, `own-pane-refused`, `over-budget`, `builtin-budget`), `bench/door-rtt.ts` (`--plain`; review F15a, F15b); tests new `test/door-plain.test.ts`, `test/box-extension.test.ts`, `test/ui.test.ts`, `test/route.test.ts`.

- [ ] **Step 1: Failing tests.**
  1. `herdr pane layout --pane "$HERDR_PANE_ID"` boxed (seatbelt fake, doors ready): routes `box`; one plain card whose argv shows the pane id expanded; Once → runs; the same call again → a new card (plain = once, `KEEP.door`).
  2. `herdr pane list` and `herdr pane read` (`herdrKind` `read`/`screen`) and `herdr pane run` (`act`): all route `box` and ask at the door; with bwrap or doors off they route as at `f432068` (`hostOnly` card, `herdrKind` tags).
  3. pi's own pane (Open question 13; review F9; tightening). The door's env for herdr has no `HERDR_PANE_ID`, `HERDR_TAB_ID` or `HERDR_WORKSPACE_ID`, because herdr's `caller_pane_id()` takes a missing target from `$HERDR_PANE_ID` (`herdr/src/cli/target.rs:207-214`). These are refused with a `V38` line and no card: `herdr pane send-text`, `send-keys`, `run`, and `herdr agent`'s mutating subcommands, when they name no explicit target, use `--current`, or target pi's pane in any form (`--pane <id>`, `--pane=<id>`, `-p <id>`, `-p<id>`, positional).
  4. Over budget → refused, no card, text names the limit.
  5. `guard-door bash -c x`, `guard-door /usr/bin/env x`, `guard-door npm publish`, `guard-door make`, `guard-door python3 x.py`, a program found only in `./node_modules/.bin` → refused; also `guard-door awk 'BEGIN{system("x")}'`, `sqlite3`, `arch -arm64 /bin/sh`, `security`, `pkill pi`, `vim` and `brew`, from the Task 5b list (review F7).
  6. Marked session: card even for a call answered Once earlier.
  7. A door call from a script the agent ran (`bash ./run.sh` whose body calls `herdr`) asks like any other (no standing answers exist, so nothing can cover it; Open question 14).
  8. `/guard keep <n>` on a door call: refused with the P1.4 line, nothing written.
- [ ] **Step 2: Implement** as in Files.
  9. Over-budget and control-byte calls at a built-in door (`ssh h <script over budget>`, an argv with `U+202E`) are refused like plain ones (review F14c).
- [ ] **Step 3: Run:** `bunx tsc --noEmit && bun test test/door-plain.test.ts test/door-verdict.test.ts test/box-extension.test.ts test/ui.test.ts test/route.test.ts`.
- [ ] **Step 4: Commit** `T23 P2.3: plain doors with one card per exact call, herdr through its door, pi's own pane refused (I.door, V25, V27, V33, V34, B25, give-up 7)`.

### Task 16: Proof duty

- [ ] **Step 1: Props.** (`I.budget`) no over-budget call gets `card` or `run`; (`V33`) a refused door key is not asked again in the session; a plain door `run` always has answer `once` and is used up by that call.
- [ ] **Step 2: Z3.** "I.budget: no door call Z3 finds over BUDGET_BYTES or BUDGET_ARGS is carded" (standalone, reading the constants).
- [ ] **Step 3: Dafny.** Lemmas `OverBudgetRefused`, `PlainOnceOnly`; `DoorVerdict` gains the plain branch and the budget; the model reads the constants from `test/dafny/model.ts`, which imports `src/budget.ts`. Oma recipe; Decide + 2; README counts.
- [ ] **Step 4: Run** `bunx tsc --noEmit && bun test test/props.test.ts test/z3.test.ts test/dafny.test.ts test/budget.test.ts`; **commit** `T23 P2.3: budget and plain door props, Z3 and Dafny lemmas (I.budget, V33)`.

### Task 17: P2.3 V17 table, live, perf, review

- [ ] **Step 1: V17 table:** herdr call, `hostOnly` card then the whole text on the host → boxed, a plain door card per exact call (tightening; give-up 7 for `V25`'s check at the door); saved allow rule for a herdr call → card every call (tightening, Open question 8); over-budget herdr call → refused (tightening); `send-text` to pi's own pane → refused (tightening); Linux and doors off unchanged.
- [ ] **Step 2: Full suite** with `BASE_ALL=1`.
- [ ] **Step 3: Live (F5 case).** In a herdr pane: `herdr pane layout --pane "$HERDR_PANE_ID"` then `herdr pane list`. Pass: each card shows the argv with the pane id expanded; the outputs reach the agent; `pg` shows two `door` cards. Ask for `herdr pane send-text <pi's pane> hi`. Pass: refused, no card. Fallback: harness `herdr-plain` (a fake `herdr` on the harness host `PATH`), `own-pane-refused`, `over-budget`.
- [ ] **Step 4: Perf.** `bun bench/door-rtt.ts --plain`: median < 10 ms.
- [ ] **Step 5: Outside review (Gemini)**; fix and commit. Last commit names `(P2.3)`.

---

## P2.4 The socket card

Depends on P2.1 and P2.3 (the "door per call" answer runs the dialing program at a plain door). Lands `I.door` (socket), `I.wall` (a refused connect is a wall with its card), `V20` (the answer names one socket path), `V21` (holds from the moment given, for the session; standing refused), `V32` (a grant only from a kernel record with this run's tag), `V33` (a socket answered or refused is not asked again in the session), `V36`, `I.keep` (socket: session; standing refused). Removes nothing.

Between PRs: none.

Review focus (Codex): the session allow names one socket path and comes after both `network-outbound` denies; the herdr socket, sockets under `ipcHidden` (`$SSH_AUTH_SOCK`'s dir, `/var/run`, `/run`), other sessions' door sockets and docker sockets never get the session answer; a socket card is a P1.3 wall card, keyed `socket:<path>`; standing refused.

### Task 18: Socket wall and its answer

**Files:** modify `src/box/walls.ts` (`wallAsk` returns `{ kind: "socket"; path; doorOnly?: string }` for an attributed `network-outbound` record whose target is a unix socket path), `src/box/seatbelt.ts` (`(allow network-outbound (remote unix-socket (path-literal p)))` for each session socket, after both denies), `src/box/types.ts` (`BoxPolicy.sockets`), `src/box/policy.ts`, `src/box/state.ts` (socket answers), `src/boundary.ts` (`Boundary.sockets`), `src/ui.ts` (socket card: "the box may talk to <path> for this session: this trusts the whole service behind it", or "run <program> at a door, asked each call", or No), `extensions/guard.ts` (the P1.3 `tool_result` card queue handles the socket kind; "door per call" adds the program's shim and its next call asks at the plain door); `bench/route-cost.ts` (`--socket`), `bench/door-harness.ts` (`socket-session`), `bench/fixtures/unix-dial.c` (a dialer outside `NET_PROGRAMS`, built by the harness; review F10a, F15); tests `test/box-walls.test.ts`, `test/box-seatbelt.test.ts`, `test/box-extension.test.ts`, `test/ui.test.ts`.

- [ ] **Step 0: Probe the record.** Only `remote:*:5432`-shaped targets have been seen for `network-outbound` (`src/box/seatbelt.ts:395`). Under the real profile with a mark, run boxed `nc -U /private/tmp/pg-probe/s.sock` against a listening `nc -lkU`, and record the kernel record's target text in `bench/RESULTS.md`. If it names the socket path, go on. If it does not, the plan's fallback holds: the wall is told (`V32`: a wall naming nothing is never granted), its `V38` text offers only "run <program> at a door, asked each call", there is no session socket allow, and tests 1 and 5 change to match; say so in the commit. With the fallback the downstream tasks change too (review F15c): Task 19's lemmas become `SocketWallNeverGranted` (no socket allow in any profile) and `HerdrSocketNeverSession`; Task 20's live and harness check becomes that the wall is told with the door-per-call offer; `--socket` is not measured; and Task 22's P2.4 row names the fallback.
- [ ] **Step 1: Failing tests.**
  1. An attributed `network-outbound` record for `/private/tmp/pg-live/s.sock` → one socket card at `tool_result` (refuse → card → retry, as folders); answer "session" → the next boxed run's profile has one allow naming that path, after both denies; the retry connects with no card (`V33`).
  2. `doorOnly`: `~/.config/herdr/herdr.sock` (and the socket `$HERDR_SOCKET` names, if set), any socket under `policy.ipcHidden`, any `DOOR_HOME/s/*.sock`, `/var/run/docker.sock` and `~/.docker/run/docker.sock`, `~/.colima/**/docker.sock` → the card offers only "door per call" and No (Open question 15). The same holds for any socket under `policy.hidden` (an ssh ControlMaster under `~/.ssh`, `~/.gnupg/S.gpg-agent*`, `~/.pi`), under `policy.never` (`~/.config/kitty`), under the marker root, for OrbStack and Docker Desktop sockets (`~/.orbstack/run/docker.sock`, `~/Library/Containers/com.docker.docker/Data/*.sock`), and for tmux sockets (`$TMUX_TMPDIR`, `/private/tmp/tmux-<uid>/*`). Paths are compared through `spellings()` and `foldName()` (review F10c). "Door per call" is not offered when the dialing program cannot be resolved, is a truncated 15-char process name, or is refused at a door (Task 5b list); then the card offers No only (review F10d).
  3. An unattributed or time-window record → told, no card (`V32`).
  4. bwrap, doors off: a socket wall keeps the `f432068` route.
  5. `/guard keep` lists a socket answered "session"; `/guard keep <n>` refused with the P1.4 line.
  6. `/guard boundary` lists `sockets: <path> (session)` (`V36`).
  7. A run whose only failure was the socket connect the card handled: `wallCardsAt` drops the `{ kind: "network" }` wall (`src/box/run.ts:611`) when every attributed `network-outbound` record was handled as a socket card. `recordWall` (`src/box/run.ts:514-520`) then does not put the command in `needsOutside`, and the retry runs boxed with the session allow (review F10b).
  8. A socket answer "session" is written as a session answer entry and replayed only after `replayable()` re-checks it, so a hand-edited session file cannot add `herdr.sock` or a docker socket (review F14a).
- [ ] **Step 2: Implement** as in Files.
- [ ] **Step 3: Run:** `bunx tsc --noEmit && bun test test/box-walls.test.ts test/box-seatbelt.test.ts test/box-extension.test.ts test/ui.test.ts`.
- [ ] **Step 4: Commit** `T23 P2.4: socket card at the wall, session allow names one socket, herdr and IPC sockets door only (I.door, I.wall, V20, V21, V36)`.

### Task 19: Proof duty

- [ ] **Step 1: Props.** (`V20`) the socket allows in a profile are exactly the session's answered socket paths; a `doorOnly` path never appears.
- [ ] **Step 2: Z3.** "V20: no socket allow Z3 finds names a door-only socket".
- [ ] **Step 3: Dafny.** Lemmas `SocketAllowOnlyAnswered`, `HerdrSocketNeverSession`. Oma recipe; Decide + 2; README counts.
- [ ] **Step 4: Run** `bunx tsc --noEmit && bun test test/props.test.ts test/z3.test.ts test/dafny.test.ts`; **commit** `T23 P2.4: socket props, Z3 and Dafny lemmas (V20)`.

### Task 20: P2.4 live, perf, review

- [ ] **Step 1: Live.** Outside pi: `mkdir -p /tmp/pg-live && nc -lkU /tmp/pg-live/s.sock`. Ask the agent to run `/tmp/pg-live/unix-dial /tmp/pg-live/s.sock hi` twice. The dialer is built by the harness from `bench/fixtures/unix-dial.c`. `nc` is in `NET_PROGRAMS` (`src/effects.ts:679`), so `nc -U` routes `legacy` and never meets the box until `T25` (review F10a). Pass: one socket card answered "session", no card on the second run, and the server prints both lines. Fallback: harness `socket-session`.
- [ ] **Step 2: Perf.** `sandbox-exec` start with one socket allow vs none, n = 40 (`bench/route-cost.ts` with `--socket`): fails above base + 1 ms median.
- [ ] **Step 3: Full suite** with `BASE_ALL=1`; **outside review (Codex)**; fix and commit. Last commit names `(P2.4)`.

---

### Task 21 (optional, owner decision): a confirm step typed input cannot pass

Not a dependency of any task. Build it only after the owner says yes (Open question 16).

Typed input reaches pi's pane through herdr `send-text`/`send-keys`, tmux `send-keys`, kitty remote control and `osascript` keystrokes; refusing pi's own pane at the herdr door (Task 15) closes one route, not all. A confirm that holds must not read from pi's terminal at all.

- [ ] **Step 1: Prototype** `door/guard-confirm.m` (Objective-C, built like Task 1 with `-framework LocalAuthentication -framework Foundation`): `LAContext evaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics` with a reason naming the exact item ("pi-guard: admit ask_user as a plain tool"). Exit 0 only on a fingerprint.
- [ ] **Step 2: Attack it** from another herdr pane: `herdr pane send-text <pi pane>` with the command and Enter, at once and 300 ms apart; `osascript -e 'tell application "System Events" to keystroke return'` (fails without Accessibility for the caller; record whether the owner's terminal has it). Pass: none confirms; a real fingerprint does.
- [ ] **Step 3: Record** the result in `bench/RESULTS.md` and in the plan's open question 16. Wiring it into `/guard admit`, `/guard keep` and `/guard off`, and adding the `standing.json` reader and writer, is a separate change after the owner's yes. Limits to state: Macs without Touch ID (Open question 16 lists the fallback), a person who approves without reading, and `cua-driver`-style GUI agents (they cannot fake a fingerprint).

---

### Task 22: Step gate

On `feat/pi-guard-boundary-step2`, after Task 20. Do not flip `T23` in the spec: the owner does that with the spec skill and decides about installing.

| Change | Check |
|---|---|
| Door socket, client, caller check, helper (P2.1) | Tasks 1-5 tests, harness, `door-rtt` < 10 ms, Dafny `DoorNeedsMember`/`NoShellDoor`/`DoorOwed` |
| P2.1 review fixes (Task 5b) | Task 5b tests, harness `quiet-long-run`, marker root unreadable under real `sandbox-exec` |
| Admit list, `/guard admit` (P2.5) | Tasks 7-9 tests, old-build load, `PlainNeverGated` |
| Built-in doors, machine (P2.2) | `test/remote.test.ts` corpus differential, `PushAlwaysAsks`, `MarkedAsksAtDoor`, `MachineOnlyThatMachine` |
| Plain doors, budget (P2.3) | `door-plain`, `budget`, `OverBudgetRefused`, `PlainOnceOnly` |
| Socket card (P2.4) | `box-walls` socket cases, `SocketAllowOnlyAnswered`, `HerdrSocketNeverSession` |
| Bash parsing and decisions | `BASE_ALL=1` sweep |

- [ ] **Step 1: Stub scan.** `/opt/homebrew/bin/git diff f432068 -U0 -- src extensions bench test proofs door ':!test/fixtures' | /opt/homebrew/bin/rg '^\+.*(TODO|TBD|FIXME|test\.(skip|only)\(|it\.skip|describe\.skip)'`. Expected: no output. The `pending T13 report` markers in `src/budget.ts` are named constants, not stubs; list them in the hand-off.
- [ ] **Step 2: Full suite and V17 sweep.** `bunx tsc --noEmit && bun test test && BASE_ALL=1 bun test test/decide-base.test.ts`. Expected: exit 0, `MOVED = {}`, pass count = Task 0 base + tests added.
- [ ] **Step 3: Dafny on oma.** Expected: Glob 13, Rules 19, Decide = 47 + 3 + 1 + 3 + 2 + 2 = 58 (or the counts the tasks recorded), 0 errors; `test/dafny.test.ts` passes on oma; `proofs/README.md` shows the same counts.
- [ ] **Step 4: Shadow report.** `bun bench/shadow-report.ts --from 2026-12-16 | tail -3` prints `looser: 0`; `bun bench/boundary-replay.ts "$HOME/.pi/agent/sessions" | tail -1` exits 0; `git status --short bench/results` shows nothing new outside `private/`.
- [ ] **Step 5: Harness.** `bun bench/door-harness.ts` all pass; `bun bench/door-rtt.ts` median < 10 ms.
- [ ] **Step 6: README.** `README.md` "Sandbox", "Doors" (new) and "Tools": the door socket and client, where it is built and what happens with no compiler; the helper; built-in and plain doors and their cards; machine in the task; the socket card; `/guard admit` (facts shown, write not available yet) and the `admit` key; the budget's provisional numbers; the Known limits of `§C` that hold from `T23` (door = host execution; a door program that types into pi's terminal; a process a host service starts on a door call's request is out of reach). Commit `T23: README for step 2, doors and tools (I.door, I.admit, V36)`.
- [ ] **Step 7: Hand-off note** in the last commit body: PR shas, test and Dafny counts, perf numbers against base, live results and fallbacks used, owner-run items not run (ssh/scp/push live and perf, hand-edited `admit` entry), and the open questions below with the answers the code took.

---

## Open questions (with the answer this plan follows)

Marked **blocking** (work stops at the named task until answered) or **provisional** (the plan follows the recommendation; the owner may overrule at merge).

1. **How pi-guard learns who called.** Node has no `LOCAL_PEERPID` or `sandbox_check`. Recommend the long-lived C relay (D1), exiting on stdin EOF. Alternatives: a per-connection C checker spawned with the accepted socket as its stdin (about 2 ms more per call; Node's stdio socket hand-off is untested under Bun); `lsof -U` (too slow). **Provisional.** Settles roadmap unproven item 6 with `test/door-caller.test.ts` against the real profile.
2. **Where the binary, socket and markers live.** Recommend `~/.local/state/pi-guard` (never written, readable) and `~/.local/state/pi-guard-run` for markers (D2). `~/.pi` fails (hidden: no read, no exec); caches and `/tmp` fail (box-writable, shared across sessions). **Provisional.**
3. **No C compiler.** Recommend doors off for the session with the `f432068` route, said in the view; no prebuilt binary in the public repo and no download (D3). **Provisional.**
4. **"Every deny precedes every allow" (roadmap P2.1 Unit) vs `V37`.** The never block is deliberately after every allow. Recommend scoping the test to `network-outbound`: the door and socket allows come after both network denies; the never block stays last. **Provisional** (roadmap wording; spec wins).
5. **Which programs are refused as door programs.** Recommend: shells, interpreters and plain wrappers from the parser's own sets (`SHELLS`, `INTERPRETERS`, `PLAIN_WRAPPERS`), plus the wrappers, launchers, multiplexers and build tools listed in Task 3, `pi` and `guard-door`; resolved by real path; any program the box can write. The lists refuse only and stay incomplete; the card is the last check (`I.door`). Widened by review F7 (Task 5b item 2): macOS exec wrappers, awk/sqlite3/expect/tclsh/lua, editors and pagers, kill/pkill/killall, `EXEC_DENIED`, and `PROJECT_CODE` minus the built-in door programs. **Provisional.**
6. **Door card ↔ P1.3 wall card.** Recommend one card machinery: the door card is a new model in `src/ui.ts` shown through the same `show()` with timeout and signal, in the same queue, logged as a `wall-card` entry with a `kind`, answers in `BoxState` with `crossingKey` keys. The difference is when: a door card shows while the process waits at the socket (D7); a socket card is a P1.3 wall card at `tool_result` (refuse → card → retry), because a refused connect has already failed. **Provisional.**
7. **How the box reaches the socket.** `(allow network-outbound (remote unix-socket (path-literal <sock>)))` after both network denies, the socket in a never-written folder (so no unlink or rebind), the client readable and executable, `PATH` led by the session's shim dir. Measured shape from prototype 2. **Decided provisionally**, tested by Task 2 against real `sandbox-exec`.
8. **Saved rules and pins vs door calls.** At `aeb7e07` a saved allow rule ran `ps`, herdr or ssh on the host without a card (until a boxed run in the session: follow-the-box), and a `settings.sandboxes` pin let ssh to that VM skip the card. Recommend: saved deny rules and hard-deny apply at every door; a saved allow rule never skips a door card (`V27` lists only a card, a standing exact answer or a machine answer; a tightening); a sandbox pin is not a machine answer: it lets through without a card exactly what `sandboxCoverage` let through at `aeb7e07` (a read-only, file or listed build command; ordinary copies) and cards everything else on that host (review F5: the earlier recommendation, a pin as a full machine answer, covered `ssh pin 'curl x | sh'`, which `aeb7e07` asked; widening refused). **Provisional;** owner may want saved rules to answer door calls ("Wider rule only by hand in the rules manager", `I.door`).
9. **herdr shim from session start, or after a first yes.** `I.door` says the client goes first in `PATH` after a plain door is allowed once. Without a shim, the first boxed `herdr` call fails at the socket wall and costs a refuse-card-retry. Recommend the shim from session start for `herdr` (and for `ps`, `pgrep`, `ssh`, `scp`, `rsync`, `git`), after a first yes for any other program. **Provisional.**
10. **A hand-edited `admit` entry.** `V31` says entries change only by `/guard admit`, "⊥ by a file write". With the write refused, reading a hand-edited `admit` key is the only way `ask_user` could work this step. Recommend following the spec by default: `ADMIT_READS_SETTINGS = false` (Task 7), so the key is parsed and shown but not used and the `ask_user` dead end stays until a confirm step exists. The owner may flip it: `pi-guard.json` is the person's settings file, never written by the box or the file tools, like `sandbox: "off"` in the same file. **Provisional.**
11. **Migration of `ATTESTED`.** "Migrates on first load" would be a file write. Recommend a built-in default merged at read time and replaced by nothing (entries add to it). **Provisional.**
12. **What a machine answer covers.** Recommend: `ssh <host> <cmd>` only. `scp`/`rsync` ask every time in both directions this step (the spec only requires uploads to ask; download coverage can come later). Owner decision 2026-12-20: `scp` and `rsync` are not door-served at all; they keep `aeb7e07`'s host card. Never a push in a remote script either (review P2.2 F12). VMs as machines (at a VM's socket) wait for the `tart` probe (roadmap unproven item 2). **Provisional.**
13. **A door call aimed at pi's own pane.** Recommend refusing herdr `send-text`, `send-keys` and `run` whose target is pi's pane (`HERDR_PANE_ID` of pi's process). Review F9 adds: the door's herdr env drops `HERDR_PANE_ID` (herdr's default target), and a mutating call with no explicit target, `--current`, or pi's pane in any flag or positional form is refused (Task 15 test 3). This does not close the typed-input route (tmux, kitty, osascript, a herdr call that names the pane differently); the `§C` Known limit stays. **Provisional.**
14. **"A call from a script asks" with no standing answers.** No standing door answer exists this step, so every door call asks; the predicate "that exact call is a command in the agent's own request" is built with the standing reader, not now (no dead code). **Provisional.**
15. **Sockets that offer only the door.** Spec names the herdr socket. Recommend also the IPC dirs the box already hides (`ipcHidden`: ssh agent, `/var/run`), every pi-guard door socket, and docker sockets (root-equivalent). Widened by review F10c: hidden and never-list sockets, the marker root, OrbStack and Docker Desktop, tmux; compared folded over spellings (Task 18 test 2). **Provisional.**
16. **A confirm step that holds.** Recommend Task 21's Touch ID prototype as the owner's decision; fallback for a Mac without Touch ID: LocalAuthentication's device-password sheet (a GUI sheet, not pi's terminal; weaker against an agent with Accessibility rights). Until then every standing write is refused. **Blocking for standing answers only** (no task in this plan waits for it).
17. **Budget numbers.** Recommend the provisional constants of Task 14 (4096 bytes, 64 args for a door card), replaced from the `T13` report. **Provisional.**
18. **Built-in door answer scope.** `I.keep` allows "once, session" for a built-in door call (not push); `KEEP` had no row. Recommend a `builtin` crossing kind with `card: "session"`, keyed by the exact argv. **Provisional.**
19. **How herdr's `hostOnly` / `herdrKind` route coexists until `T27`.** Recommend (D5): leave `HOST_ONLY`, `hostOnly`, `herdrKind` and its tags in place (Linux, doors off, `/guard off` and a session whose box is off use them unchanged; `T27` deletes them). On Seatbelt with doors ready, `doorServed` makes `outsideReason` skip only the commands a door serves, including herdr's `net` (screen) and `remote-exec` (act) tags, so the call routes `box` and herdr reaches the host only through its plain door. Tags stay, so decisions and `MOVED = {}` stay. `state.related` and follow-the-box keep guarding the routes not boxed (`V33`). **Provisional.**
20. **The door process.** Recommend D8: no shell, stdin closed, an env allowlist (`SSH_AUTH_SOCK` for built-in doors only, `HERDR_*` for herdr only), `cwd` a fixed empty folder (git: the repo, after `gitPreflight`), its process group killed when the call ends. **Provisional.**

21. **`git pull`, `git clone` and `git submodule update` at T23** (review F1; if one reaches the git shim from inside the box, the door refuses it, Task 10 item 6). `gitPreflight` sends `pull` and `submodule` to a card before `startBox` (`src/box/git-preflight.ts:15`). At a door, the host would run their merge, checkout and hooks outside the box with no checkpoint. Recommend keeping the `f432068` route this step (a legacy card, on the host, as at `aeb7e07`; no loosening). Then `V34`'s T23 stage does not hold for these three, as for network calls until `T25`. Alternatives: refuse them on Seatbelt with doors ready (a tightening that breaks `git pull` workflows), or run `git fetch` at the door and `git merge` in the box (a rewrite of the agent's call). **Owner decision; provisional.**
22. **ssh with a script on stdin** (`ssh h bash <<EOF`, the `INCIDENT` case; review F11c). The door's stdin is closed (D8), so this form is refused at the door with a `V38` line that says to pass the script as the remote command. It was a host card at `aeb7e07` (tightening). Alternative: stream stdin through the relay as a new frame type; the card cannot show a stream. **Owner decision; provisional.**
23. **Session answers for built-in calls, machines and sockets across resume** (review F14a; `I.boundary`). Recommend writing them as session answer entries and replaying them only after `replayable()` re-runs today's checks (Tasks 11 and 18). Review P2.2: never in a session with no person present (F13), and a git entry only with its `where` (F11). **Provisional.**
24. **Peer identity by audit token** (review F8d). `sandbox_check_by_audit_token` is private API, like `sandbox_check`. Recommend using it when the relay's start probe finds it, else the pid with a start-time recheck (Task 5b item 6). **Provisional.**
25. **Door git without home or system config** (review P2.2 F1, owner decision "allowlists"). The door's git reads no `/etc/gitconfig` and no `~/.gitconfig`, so a system credential helper (osxkeychain) and personal url rewrites do not apply there: an https remote that needs a helper fails at the door (ssh remotes work through `~/.ssh/config`). Alternatives: a guard-owned global that includes `~/.gitconfig` (the allowlist then reads it too), or a credential helper the guard names. **Owner decision.**
26. **ssh options and remote-script reading** (review P2.2 F16, baseline). With any ssh option, `remote.ts` declines to expand the script, as at `aeb7e07`: such a call is a once-only card with its exact-call key, never run without a person, but a host-scoped deny rule or a remote hard-deny no longer refuses it before the card, and a push in it carries no `push` key. Recommend separating destination and script extraction from coverage eligibility in a later step. **Recorded; no change in P2.2.**

## Contradictions found while planning

- Admit list place: `SPEC-decidable.md` `I.admit` says `~/.pi/agent/pi-guard/ ?`; the roadmap says the `admit` key of `~/.pi/agent/pi-guard.json`. This plan follows the roadmap (the spec marks its path `?`).
- Roadmap P2.1 Files names `bin/guard-door` as the client, which reads as a tracked file; it must be compiled (perf gate), so the tracked file is `door/guard-door.c` and the binary lives under `DOOR_HOME`.
- Roadmap P2.1 Unit "every deny precedes every allow" contradicts `V37` (never denies after every allow). Open question 4.
- Roadmap P2.2 and P2.4 standing answers (machine, socket) and P2.5's "`ask_user` works once admitted" conflict with Override 5 (no standing write); their Results are cut back to the session scope and to the refusal hint.
- Roadmap P2.5 "the current `ATTESTED` entry migrates on first load" is a write without a confirm; Open question 11.
- The task brief places `serviceKind` in `src/effects.ts`; it is in `src/admit.ts:157` (`herdrKind` is in `src/effects.ts:1271`, `HOST_ONLY`/`hostOnly` in `src/box/boxable.ts:27`).
- `V31` "⊥ by a file write" vs a person's hand-edited settings entry; Open question 10.
- `V34` at T23 ("a host program runs only at a door") vs `git pull`, `clone` and `submodule update` kept on the legacy route; Open question 21.

## Review round 1 (Gemini, 2026-12-20)

Review: `/Users/noomz/Projects/Opensources/pi-extensions/.planning/research/redesign/R-gemini-plan-review-t23.md` (agy, plan at `3a41ef3`). Each finding was checked against the code at `326e20d` (P2.1 `f970843..c53884c`, P2.5 `5dca48a`, `7f21bf5`, `326e20d`). Paths are under `pi-guard/` unless shown otherwise. Verdicts: confirmed, partly (some of it holds), or not held. Fixes tighten what `aeb7e07` allowed or leave authority unchanged. The only proposed widening, a sandbox pin as a full machine answer (F5), is refused.

| # | Finding (short) | Verdict | Evidence | Fixed in |
|---|---|---|---|---|
| F1 | git door: `-c`/pack flags/box-written `.git/config` run host code; `pull`/`submodule` never reach the door | confirmed (plan) | `src/box/git-preflight.ts:15` (`pull`, `submodule` in `UNLISTABLE`), `:55`, `:101-111` (fetch/push pass unchecked); `src/git-review.ts:32-38` (`gitRunDir` null on `-c`); `extensions/guard.ts:1637` (preflight before `startBox`) | Task 10 item 6; Task 11 test 8; Task 13 V17; Open question 21 |
| F2 | ssh door: option check misdescribed, `ssh -G` runs box-chosen `-F`; remote hard-deny and deny rules skipped; unexpandable scripts; local-exec options | confirmed (plan) | `src/sandbox.ts:51` (`ssh -G -vv ...argv` on the host), `:60` (`matchesPin` is pin-only, private); `src/decide.ts:255` (remote scripts meet hard-deny with `REMOTE_ENV` only there); `src/remote.ts:126`, `:158` | D6 note; Task 10 items 1, 2, 9; Task 13 V17 |
| F3 | marker root not on the never lists and readable; cross-session caller bypass; session8 collides | partly | not on the card or file-tool lists: `src/door/places.ts:15`, `src/box/policy.ts:27-35`, `:149-156`, `src/box/walls.ts:170-187`. But the claimed bypass also needs a person to approve a wall card for the other session's marker folder, and a reach to that session's socket, which the profile allows by `path-literal` of its own socket only (`src/box/seatbelt.ts:231`). session8 not held: sha256 (`src/door/places.ts:37`). Modes moot: same uid, relay `umask 077` (`door/guard-door.c:298`), `0700` dirs (`src/door/server.ts:159`) | D2; Task 5b item 1; Task 6 V17 |
| F4 | P2.5 lets `bash`/`edit`/`write` take role `plain` | confirmed (plan); fixed in code | `src/admit.ts:75-79` (`roleRefusal`, `5dca48a`) | Task 7 test 3; Task 9 step 2 |
| F5 | a sandbox pin as a full machine answer widens `aeb7e07` | confirmed (plan loosened) | `src/sandbox.ts:87` (`sandboxCommand` subset), `:160` (`sandboxCoverage` on `Prepared`) | Task 10 item 7; Open question 8 changed (widening refused) |
| F6 | door path checks: symlinks, case, flag values, `.env`, scp/rsync trees and download targets | partly | held already: a direct link and APFS case/volume through `spellings()`/`foldName()` (`src/effects.ts:486-490`, `:397`) in `neverListEntry` (`src/box/policy.ts:125-135`). Open: only `--x=/abs` is read (`src/door/verdict.ts:113`); no `-fval`, `file://`, `isSecretPath` or tree walk; download targets plan-only | Task 5b item 3; Task 10 item 8 |
| F7 | `REFUSED_DOOR` misses wrappers, versioned interpreters, `security`, runners | partly | versioned names not held: `family()` (`src/door/programs.ts:22-25`). Missing names confirmed (`:9-17` vs `src/box/boxable.ts:86`, `src/box/seatbelt.ts:32`). Unreachable in P2.1: only `ps`/`pgrep` are served (`src/door/verdict.ts:137`) | Task 5b item 2 (git kept off the list); Task 15 test 5; Open question 5 |
| F8 | relay: JSON escaping, no multiplexing or caps, the wait kills quiet approved runs, pid reuse | partly | (a) not held: base64 fields and a shape-checked run id (`door/guard-door.c:123-131`, `:196-226`). (b) partly: `poll` (`:310-357`) and `MAX_REQ` (`:48`, `:252`) exist, but there is no idle deadline (64 slots, `:49`), and blocking writes take up to 5 s (`:266`, `:346-347`). (c) confirmed: between-frame wait (`:432-436`) with `waitMs` = card + 10 s (`extensions/guard.ts:382`). (d) partly: `LOCAL_PEERPID` read at request time (`:191`) | D7; Task 5b items 4, 5, 6; Open question 24 |
| F9 | herdr own-pane check bypassed with no target, `-p`, `--pane=`, `agent` | confirmed (plan) | D8 forwarded `HERDR_*`; herdr defaults the target to `$HERDR_PANE_ID` (`/Users/noomz/Projects/Opensources/herdr/src/cli/target.rs:207-214`) | D8; Task 15 test 3; Open question 13 |
| F10 | socket card: `nc -U` never boxed, network wall breaks the retry, `doorOnly` too narrow, door-per-call for refused dialers | confirmed (plan) | `src/effects.ts:679` (`nc` in `NET_PROGRAMS`); `src/box/run.ts:611` (network wall), `:514-520` (`recordWall` → `needsOutside`) | Task 18 tests 2, 7; Task 18 Files; Task 20 step 1; Open question 15 |
| F11 | D6 before `gitIsLocal` breaks local git; `scp README.md` contradicts item 8; corpus parity impossible; rsync shim breaks local rsync | confirmed | `src/door/verdict.ts:63-67` (`relativeArg` exists-under-cwd); `test/remote.test.ts:13`, `:37`, `:40-47`, `:137` | D6 note; Task 10 items 1, 3, 6, 8; Task 11 test 7; Task 13 steps 1, 3; Open question 22 |
| F12 | P2.5 tests: old-build warning breaks `standing.test`, `-e` tools unrepresentable, `admitTool` signature and hint | confirmed (plan); fixed in code | `test/standing.test.ts:129-135`; `7f21bf5` (scope `temporary`, origin `top-level`); `src/admit.ts:173-182` (no hint for `job_run`) | Task 7 tests 6, 8, Step 2, Step 3 |
| F13 | async build vs start notice, run map before `startBox`, no cleanup at `tool_execution_end`, home not canonical | not held (code) | view says `starting` then refreshes; `extensions/guard.ts:1661` (set after `startBox`), `:1250` and `:1218` (delete and `abortRun` before `finishBox` and at `tool_execution_end`); `src/door/places.ts:40` (`physical(env.home)`) | Task 4 test 8 and Step 2 text match the code |
| F14 | spec items without tasks: answers across resume, provenance at doors, budget on expanded ssh, C1/DEL/BiDi, keep listings | confirmed (plan) | plan text (Tasks 11, 14, 15, 18); `SPEC-boundary.md` `I.boundary`, `§C`, `I.keep`; `SPEC-decidable.md` `I.budget` | Task 10 item 10; Task 11 test 9; Task 14 step 1; Task 15 Files, test 9; Task 18 test 8; Open question 23 |
| F15 | verification uses bench flags and harness scenarios no task adds; Task 18 fallback breaks later tasks | confirmed | `bench/route-cost.ts:11`, `:13` (no `--socket`); `bench/door-rtt.ts` (no flags); `bench/door-harness.ts:19-20` (`--only` only) | Tasks 11, 15, 18 Files; Task 18 step 0 |
| F16 | plan references: `remoteScript`/`expandRemote` lines reversed; `AdmitTool` not in the Dafny differential | confirmed | `src/remote.ts:126` (`remoteScript`), `:158` (`expandRemote`); no `AdmitTool` in `test/dafny/model.ts` or `test/dafny.test.ts` at `326e20d` (added since in `64bdcd8`) | Task 10 item 1; Task 9 step 2 |

Line numbers in this table were re-checked with `git show 326e20d:<file>`; the P2.1 door and box files did not change between `c53884c` and `326e20d`.

Owner decisions this round raises: Open question 21 (`git pull`, `clone`, `submodule update` on the legacy route vs `V34` at T23), 22 (ssh with a script on stdin refused), 23 (session answers across resume), and 24 (private API for the audit token). The change to Open question 8 refuses a widening, so it needs no owner decision.

## Review P2.2 (Codex, 2026-12-20)

Review: `/Users/noomz/Projects/Opensources/pi-extensions/.planning/research/redesign/R-codex-review-p22.md` (20 findings, request changes) of `9e17e9a..39953dd`. Owner decision 2026-12-20 21:20 ICT: "Allowlists + no scp/rsync". Each finding was checked against the code first. Verdicts: confirmed, partly, or not held. Fixes are commits `8b18006`..`70861ab`, `a4231df` and `1a73676` on this branch.

| # | Finding (short) | Verdict | Fixed in | Test |
|---|---|---|---|---|
| F1 | executable git config from box-writable files | confirmed | `6aeb43d` (key allowlist under the door's own config setup) | `door-builtin` "F1" on real repos |
| F2 | default hooks run on the host | confirmed | `6aeb43d` (guard-owned empty `core.hooksPath` and other `-c` pins) | `door-builtin` "F2" (real fetch, hook not run) |
| F3 | `-C` applied twice; lexical `..` | confirmed | `dca2c80` (one canonical argv and `cwd`) | `door-builtin` "F3" |
| F4 | ssh `-I` (PKCS#11) passes | confirmed | `6aeb43d` (short-option allowlist) | `door-builtin` "F4" |
| F5 | git option abbreviations | confirmed | `6aeb43d` (exact per-subcommand allowlist) | `door-builtin` "F5" |
| F6 | download into a directory destination | confirmed | `b4a4afc` (scp/rsync off the door) | `door-builtin` owner-decision block, `route` |
| F7 | links under recursive uploads | confirmed | `b4a4afc` (removed) | same |
| F8 | local-to-local scp on the host | confirmed | `b4a4afc` (local copies run in the box) | same, harness `scp-no-door`, `rsync-local` |
| F9 | attached `-i` skips secret checks | confirmed | `6aeb43d` | `door-builtin` "F9" |
| F10 | checks expire while the card is open | confirmed (git only after C) | `b4a4afc` (git verdict again before spawn) | `door-socket` "F10" |
| F11 | exact git answers cross repositories | confirmed | `dca2c80` (`where` in key, card, entry) | `door-builtin` "F11" |
| F12 | machine answer covers a remote push | confirmed | `24eba6f` | `door-builtin` "F12", props, Z3 |
| F13 | headless resume reaches the host | confirmed; reproduced at `aeb7e07` (blocked) and HEAD (boxed, then run) | `8b18006` | `door-socket` "F13", `atChoke` |
| F14 | saved ask rule, provenance lose their card | confirmed | `24eba6f` (`mustAsk`), `1a73676` (git traces endpoints only, so plain words force no card) | `door-builtin` "F14", item 10, Dafny `MustAskAsks` |
| F15 | mark read before async checks | confirmed | `8b18006` (live mark at the choke point), `a4231df` (read again after git's re-check; the re-check's kind must still be a run) | `door-socket` "F13, F15", "F15 (advisor follow-up)" |
| F16 | ssh options stop remote-script reading | confirmed, baseline (`aeb7e07` too) | recorded (Open question 26) | props note |
| F17 | session grant before verified start | confirmed | `8b18006` (grant on `spawn`) | `door-socket` "F17" |
| F18 | inconclusive probe sweeps a live session | confirmed | `70861ab` | `door-sweep` "F18" |
| F19 | V17 differential never loads `aeb7e07` | confirmed | `1ef1708` (`door-base.json` from `aeb7e07`'s extension) | `door-builtin` item 1 |
| F20 | proofs assume derived machine/push | confirmed | `288aca4` (props and Z3 on production facts vs `door-oracle.ts`) | `props`, `z3` "F20" |

Residuals: F10 leaves the moment between the last check and git's own config read; keys git uses to run programs on fetch and push are pinned on the command line, but a rewritten remote URL, `url.*.insteadOf` or include could still change the destination in that moment. F16 stays as at `aeb7e07` (Open question 26). Door git drops system and home config (Open question 25).

## Review P2.3 (Gemini, 2026-12-21)

Review: `/Users/noomz/Projects/Opensources/pi-extensions/.planning/research/redesign/R-gemini-review-p23.md` (13 findings, request changes) of `e00e53e..6616454`. Triage by the main thread; each finding checked against the code first. Fixes are commits `1962515`..`0ae785b` on this branch (with `4ebb408` for the P2.4 terminal sockets).

| # | Finding (short) | Verdict | Fixed in | Test |
|---|---|---|---|---|
| 1 | plain doors and `ssh -i` skip the pre-spawn re-check | confirmed (git only re-checked) | `cad4d03` (every door kind re-runs its verdict on a fresh ctx; verdict, door, key, program, argv, folder or machine changed refuses; PATH from the fresh ctx) | `door-plain` "review P2.3 #1" (plain link swap, program moved, helper key refused meanwhile, ssh -i key swap) |
| 2 | never-list ancestors (incl. `$HOME`) pass `badArg` | confirmed | `1962515` (`containsNever` on every spelling) | `door-plain` "#2" |
| 3 | herdr own-pane check bypassed by option placement | confirmed | `e2c1706` (allowlist before the group: `--machine`, `--session`, `--remote`, `--remote-keybindings`, and `=v` forms, from herdr `target.rs`; only `-h`/`--help` between group and verb; else refused, `--` too) | `door-plain` "#3" |
| 4 | wrappers reach plain doors; built-in names not folded | partly: no names added (refused lists stay incomplete, the card is the last check); folding confirmed | `e8f019d` (`builtinDoorFamily`: case, version incl. `git-2.47`, alias `openrsync`; `sftp` joins the built-in family) | `door-plain` "#4" |
| 5 | door cwd writable, inside `DOOR_HOME` | confirmed | `00efbb8` (`~/.local/state/pi-guard-cwd`, mode 0555, shared, never removed; before each spawn: a real folder, 0555, this user's, empty, not box-writable) | `door-plain` "#5" |
| 6 | card spoofing: `\n`/`\t` ambiguous, Cf/Zl/Zp shown, outer command | confirmed | `c56fb78` (a word with a control is shown as `$'..'`; Cf, Zl, Zp refused by the budget and escaped by `printable()` by code point) | `budget` "#6", `door-plain` "#6" |
| 7 | plain cards drop provenance | confirmed | `6a79ee1` (`monitor.cameFrom` on the argv; note on the card) | `door-plain` "#7" |
| 8 | helper Once never reaches `hooks.started` | confirmed | `4b3401c` | `door-plain` "#8" |
| 9 | `boxCanWrite` does not resolve links | confirmed | `d7364de` | `door-plain` "#9" |
| 10 | reap on `close`, not `exit` | confirmed | `d13bddc` | `door-plain` "#10" (grandchild keeps stdout) |
| 11 | `,`/`;` lists and `%2e%2e` in `file://` | confirmed; also an undecodable `file://` value was skipped (fail open) | `3223517` (lists split; URL paths read decoded; undecodable refused) | `door-plain` "#11" |
| 12 | per-program shim after a Once not built | confirmed, left (owner, Open question 9); P2.4 added `DoorServer.addShim` for the socket card's door per call only | — | — |
| 13 | budget proofs miss unshowable chars; plain prop vacuous | confirmed | `0ae785b` (`Decide.FitsBudget` and `budgetSmt` gain `showable`; differential generates unshowable chars; props require plain card, plain refuse, helper run) | `dafny`, `z3`, `props` |

P2.4 item from the brief: sockets of the terminal that hosts pi are door only, read from pi's environment (`TMUX`, `KITTY_LISTEN_ON` with kitty's `-pid` rule, `WEZTERM_UNIX_SOCKET` and its `wezterm` folder, `ALACRITTY_SOCKET`, `NVIM`, `STY`/`SCREENDIR`, `HERDR_SOCKET_PATH`/`HERDR_SOCKET` with herdr's stem rule, `HERDR_CLIENT_SOCKET_PATH`, `ZELLIJ`), plus other instances of the same terminal (a trailing number): `4ebb408`, `sockets-terminal`.

Residuals: #1 leaves the moment between the re-check and the program's own open. The door cwd (#5) is checked, not locked: a host program that chmods it can write there until the next check refuses. A zero-width joiner in an emoji is now refused at a door (#6).

## Review P2.4 (Codex, 2026-12-21)

Review: `/Users/noomz/Projects/Opensources/pi-extensions/.planning/research/redesign/R-codex-review-p24.md` (11 findings, request changes) of `e00e53e..60ff722`. Each reproduced by a failing test first. Fixes are commits `bd5dabf`..`9563249` (with `4ebb408` and `cad4d03` shared with the Gemini review).

| # | Finding (short) | Verdict | Fixed in | Test |
|---|---|---|---|---|
| 1 | terminal sockets get session access; `HERDR_CLIENT_SOCKET_PATH`, API paths without `.sock` | confirmed | `4ebb408` | `sockets-terminal` (card, replay, profile) |
| 2 | pending socket card crosses a session reset | confirmed | `bd5dabf` (cleared on reset, bound to its generation, never joined without UI) | `door-socket` "Codex #2" |
| 3 | plain doors skip the V40 re-check | confirmed | `cad4d03` | `door-plain` "review P2.3 #1" |
| 4 | socket grants survive resume with doors off | confirmed | `5f941dc` (a socket allow only while a door is ready) | `door-socket` "Codex #4" |
| 5 | headless retry after a socket wall regresses V17 | confirmed (aeb7e07: block; HEAD: box) | `ba676fc` (only an answered socket card handles the network wall); `door-base.json` gains `retries` from aeb7e07's extension | `door-socket` "Codex #5" |
| 6 | one door-per-call answer installs several programs | confirmed | `26c8cc9` (the dialer the card showed) | `door-socket` "Codex #6" |
| 7 | the door retry takes the legacy host route | confirmed | `d212540` (linked programs route by bare name; never a built-in family name) | `door-socket` "Codex #7" |
| 8 | socket path offer vs profile; ambiguous rendering | confirmed | `8d67472` (one eligibility in `socketDoorOnly`; `pathShown`) | `sockets-terminal` "#8" |
| 9 | exit-zero socket refusal disappears | confirmed | `220a855` | `door-socket` "Codex #9" |
| 10 | startup boundary omits restored sockets | confirmed | `e69ce61` (a second notice when replay restores answers, before any run) | `door-socket` "Codex #10" |
| 11 | socket proofs blind to classification errors | confirmed | `9563249` (README states the lemmas as conditional on `socketDoorOnly`; `sockets-oracle` checks it against an independent table of forbidden endpoint families with spelling, link and env variants; it fails on `00efbb8`'s classifier) | `sockets-oracle` |
