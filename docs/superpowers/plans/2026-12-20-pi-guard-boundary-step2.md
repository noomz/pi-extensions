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

All code paths below are relative to `pi-guard/` in the worktree `/Users/noomz/Projects/Opensources/pi-extensions-worktrees/t23-step2`. Run every command from `/Users/noomz/Projects/Opensources/pi-extensions-worktrees/t23-step2/pi-guard` unless a step says otherwise. Line numbers were read at `c31d928` (code as at `f432068`) on 2026-12-20; re-check them with `/opt/homebrew/bin/rg -n` before editing, since earlier tasks move them.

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
- **D2 Places.** Door home `DOOR_HOME = ~/.local/state/pi-guard`: `bin/<hash>/guard-door` and its program symlinks, `s/<session8>.sock` (well inside the 104-byte `sun_path` limit; tested), `build.log`. Run markers in a sibling `~/.local/state/pi-guard-run/<session8>/<run>/probe`, plus `~/.local/state/pi-guard-run/control`. Not under `~/.pi`: `.pi` is in `HIDDEN_DIRS` and the profile's last block denies `file-read*` there, so the box could not exec the client. `DOOR_HOME` joins `NEVER_WRITTEN` (so `containsNever` stops any folder card offering it, and the final never block denies its writes). The marker folder must not be in the never list: the final never deny would beat the marker allow and every caller would fail. It must not be under a shared writable dir either (`/tmp`, scratch tmp and cache are shared across sessions, so another session's box would pass). (Open question 2.)
- **D3 Build.** Tracked source `door/guard-door.c`. At `session_start`, `src/door/build.ts` finds a compiler without the GUI install prompt that `/usr/bin/cc` can raise: `xcode-select -p` exits 0, then `xcrun --find clang`. It hashes the source, `clang --version` and `uname -m` (sha256), and reuses `bin/<hash>/guard-door` when present and executable; otherwise it compiles into a temp name in `bin/` and renames. The build runs async; doors are off until it is ready. No compiler, or a failed build: doors are off for the session, every call keeps the `f432068` route (`V17`-safe), the boundary view says `doors: off (no C compiler: xcode-select --install)`, and `V34`'s `T23` stage does not hold for that session (stated in the README). (Open question 3.)
- **D4 Shims.** A per-session `bin` dir `DOOR_HOME/p/<session8>/` of symlinks to the client is first in the box `PATH`: `ps`, `pgrep` (P2.1), `ssh`, `scp`, `rsync`, `git` (P2.2), `herdr` from session start (P2.3, Open question 9), and a program first allowed at a plain door (P2.3). `git` sends every call out; pi-guard answers a local subcommand with `local <abs path of git>` and the client `execv`s that path inside the box, never through `PATH`. A program called by absolute path (`/usr/bin/ssh`) still meets the box's walls, and its `V38` text names the door. (Open question 9.)
- **D5 Routing until `T27`.** On Seatbelt with doors ready, `outsideReason` (`src/box/boxable.ts:49`) skips a command a door serves: `host-only` for `ps`/`pgrep` (P2.1) and `herdr` (P2.3), `remote`/`net`/`publish` for ssh, scp, rsync and git remote commands (P2.2), and herdr's `net` (screen) and `remote-exec` (act) tags (P2.3). One predicate, `doorServed(c, doors)`, in `src/door/served.ts`. Linux, doors off, `/guard off` and a session whose box is off keep the `f432068` route, `HOST_ONLY`, `herdrKind`, follow-the-box and related-call cards (`V33` until `T27`). Decision tags do not change, so the `BASE_ALL=1` sweep stays `MOVED = {}`. (Open question 19.)
- **D6 Door checks, in order, on the expanded argv** (the static gate saw only the text): (1) the caller (D1); (2) `hard-deny`, then saved deny rules, on the argv as one command; (3) the monitor (`§C`: applied at every door call); (4) the program, resolved on pi's host `PATH` with every dir inside a boundary folder, scratch or a cache dropped: refused if not found, if the box can write it, or if it is a refused door program (Open question 5); (5) an argument naming a guard path (`isGuardPath`) or a never-list entry, or a relative path argument: refused; (6) `serviceKind` start: refused (`V23`); (7) the budget (P2.3); (8) a session marked by a secret read: every door call asks, whatever answer exists; (9) an answer in scope (session, machine, once), else a card. A saved allow rule never skips a door card (Open question 8). Pure in `doorVerdict`. (Open questions 5, 8, 17.)
- **D7 Card from a socket message.** The socket handler has no `ctx`. `startBox` sets `PI_GUARD_RUN=<runId>` in the box env and pi-guard maps run id → `{ ctx, toolCallId, signal, generation }` while the call is in flight. The door card reuses `show()`'s `{ timeoutMs, signal, onTimeout, onAbort }` (P1.3), the P1.3 card queue (never two cards open), `BoxState` answers and refusals, and appends a `wall-card` entry whose card has `kind: "door" | "helper" | "builtin" | "socket" | "machine"`. The client's read timeout is the card timeout + 10 s. On card timeout the client prints `pi-guard: waiting for the person (no answer yet); run it again to ask again` and exits 75: waiting, not a refusal (`V28`, `V38`). No UI: refused with a `V38` line. The call ending or Esc aborts the card by signal (`P2-card-timing.md` BX). (Open question 6.)
- **D8 Door process.** Spawned by pi-guard with `execFile` semantics (no shell), stdin closed, env from an allowlist (`HOME`, `USER`, `LOGNAME`, `LANG`, `LC_*`, `TERM=dumb`, the host `PATH`; `SSH_AUTH_SOCK` for built-in doors only; `HERDR_*` for `herdr` only), `cwd` = a fixed empty folder outside the session's folders (git: the repo, behind `gitPreflight`). Output streams back through the relay as base64 frames; the client writes them to fd 1 and 2 and exits with the program's code. A door process that outlives its call is killed with its process group when the call ends (no jobs until `T24`). (Open question 20.)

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
  8. `/guard boundary` and the start notice list `doors: process list (helper)`, or `doors: off (<why>)` (`V36`); the prompt guideline names `guard-door <program> <args>`.
  9. `test/door-caller.test.ts` (darwin, real build): the relay refuses `nc -U` from this unboxed test process; refuses a process boxed with another session's profile (other marker home); refuses a boxed process that names another run's id; accepts the right run. Each refusal reaches pi-guard as nothing (no line on the relay's stdout).
  10. The relay exits within 1 s when its stdin closes, and the socket file is gone.
- [ ] **Step 2: Implement.** `session_start` starts `buildDoor` without awaiting it; when it resolves, the server starts and `sessionBoundary` is rebuilt (doors ready from then on; calls routed before that keep the `f432068` route). `boxGate`/`routeOf` get `doors` through `RouteCtx`. The run map entry is added in `boxRun` before `startBox` and removed in `tool_result` after `finishBox`.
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

### Task 6: P2.1 V17 table, live, perf, review

- [ ] **Step 1: V17 table** in the PR's last commit body:

| `aeb7e07` behaviour | After P2.1 | Give-up / reason | Check |
|---|---|---|---|
| `ps`/`pgrep` call: `hostOnly` card, then the whole command text on the host | boxed; the `ps`/`pgrep` part asks at the helper door, the rest stays in the box | tightening (box ⊂ host; the helper runs a fixed command) | Task 4 tests 1, 2 |
| saved allow rule for `ps`: no card until a boxed run in the session (follow-the-box) | helper card every call (once) | tightening | Task 3 test 3 |
| doors off, bwrap, paused | unchanged | none | Task 4 test 1 |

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
  3. Role `gated` for a tool named `bash`, `edit` or `write`: the same decide, gate, box and record path as the built-in (`V31`); role `gated` for any other name → the entry is skipped with a warning (no gated role exists for it).
  4. A malformed entry (bad regex, missing fact, unknown role): skipped with a warning; the others load.
  5. `job_run` stays refused whatever the list says (`V23`).
  6. The refusal reason ends with `; to admit it after you look at it: /guard admit <tool>` (`V38`).
  7. `edit`/`write` of `~/.pi/agent/pi-guard.json` and a boxed write there are refused (already: guard path and hidden `.pi`; assert it for this file).
  8. `aeb7e07` and `f432068` load with an `admit` key present and ignore it (extend `test/fixtures/old-build-load.ts`).
- [ ] **Step 2: Implement.**

```ts
export interface AdmitEntry { tool: string; pkg?: string; source: RegExp; scope: "user"; origin: "package"; path: string; role: "plain" | "gated"; refuse?: Readonly<Record<string, string>> }
export const DEFAULT_ADMIT: readonly AdmitEntry[]   // today's pi-better-sandbox entry, one AdmitEntry per tool
/** Open question 10: false follows V31 (entries change only by /guard admit); true reads hand-edited entries (owner overrule). Same pattern as OUTSIDE_ROOT_KEEPS_CARD. */
export const ADMIT_READS_SETTINGS = false;
export function admitList(settings: readonly AdmitEntry[] | undefined, agentDir: string, readSettings = ADMIT_READS_SETTINGS): readonly AdmitEntry[]
export function admitTool(name: string, info: ToolIdentity | undefined, list: readonly AdmitEntry[]): Admission
```
`path` in a settings entry may be absolute or relative to the agent dir; compared after `path.resolve`.
- [ ] **Step 3: Run:** `bunx tsc --noEmit && bun test test/admit.test.ts test/store.test.ts test/extension.test.ts`.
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
- [ ] **Step 2: Dafny.** `AdmitTool` (`proofs/Decide.dfy:305`) takes a list of entries with a role; `NotReviewedRefused` and `AttestedOnlyInRole` restated over the list; new lemma `PlainNeverGated` (a plain-role entry never gives `Gated`, and a gated role only for `GATED` names). Model differential updated. Oma recipe after rebase onto P2.1 (Override 2). Expected Decide = (count after P2.1) + 1.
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
  1. (`V17`, `V25`) Differential over the `test/remote.test.ts` corpus: for each command, `builtinVerdict` on its expanded argv refuses exactly where `aeb7e07`'s decision was `deny`, and asks exactly where it asked; nowhere does it run without an answer where `aeb7e07` asked. The checks are called where they live: the ssh option check (`src/sandbox.ts:70`, `sandboxCoverage` `:160`), `expandRemote`/`remoteScript` (`src/remote.ts:126`, `:158`), `reviewTarget`/`pushSummary` (`src/git-review.ts:18`, `:210`), `gitPreflight` (`src/box/git-preflight.ts:101`).
  2. (`V23`) A lifetime form in a remote script (`ssh h 'nohup x &'`, `setsid`, `disown`) is refused, with or without a machine answer.
  3. (`V20`) A machine answer for `omarchy-ts` covers `ssh omarchy-ts <cmd>` (any remote command the option check and expansion pass) and nothing else: not `ssh other`, not `ssh -o ProxyCommand=... omarchy-ts` (the option check still refuses), not `scp README.md omarchy-ts:/tmp/` (uploads ask), not `rsync` either way (Open question 12).
  4. (`V27`) `git push` gives `card` with a `push` key after any session or machine answer.
  5. Marked session: `ssh` to a machine in the task gives `card`.
  6. `git status`, `git commit` and every other local subcommand give `run` with `answer: "local"` and the absolute host git path; `git fetch`, `pull`, `clone`, `ls-remote`, `remote update`, `submodule update` and `push` give the built-in branch. Aliases and `-c` options are read as `gitRunDir`/`commitSource` read them today.
  7. A sandbox pin (`settings.sandboxes`) that `sandboxCoverage` accepts counts as a machine answer for that host (Open question 8).
  8. `scp`/`rsync`: a relative local operand is refused; an absolute local download target must be inside a boundary folder, else refused.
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

**Files:** modify `src/ui.ts` (built-in door card: once, session; ssh adds "put <host> in the task for this session"; push card as today's push review), `src/door/server.ts` (built-in env with `SSH_AUTH_SOCK`; git `cwd` = repo), `src/door/places.ts` (shims `ssh`, `scp`, `rsync`, `git`), `src/box/boxable.ts` (`doorServed` for ssh, scp, rsync, git remote), `extensions/guard.ts` (`/guard keep` lists machines; `/guard keep <n>` for a machine refused with the P1.4 line); tests `test/box-extension.test.ts`, `test/ui.test.ts`, `test/route.test.ts`, `test/door-socket.test.ts`.

- [ ] **Step 1: Failing tests.**
  1. `ssh omarchy-ts uname -a` (seatbelt fake, doors ready): routes `box`; one built-in card; "machine for this session" → runs; a second `ssh omarchy-ts uptime` → no card. `/guard boundary` lists `machines: omarchy-ts (session)` (`V36`).
  2. Built-in answer "session" for one exact call: the same argv again → no card; another argv → card.
  3. `git status` in the box: the client gets `local`, execs git in the box (the write wall rules apply), no card.
  4. A command mixing a door program and a network command (`git fetch && curl ...`): `legacy` route (curl needs the network, `T25`).
  5. bwrap, doors off: `ssh`, `git push` route as at `f432068`.
  6. `/guard keep <n>` on a machine item: refused with `not available yet: needs a confirm step typed input cannot pass`, nothing written.
- [ ] **Step 2: Implement** as in Files.
- [ ] **Step 3: Run:** `bunx tsc --noEmit && bun test test/box-extension.test.ts test/ui.test.ts test/route.test.ts test/door-socket.test.ts test/door-builtin.test.ts`.
- [ ] **Step 4: Commit** `T23 P2.2: ssh and git through built-in doors, machine in the task for the session (I.door, V19, V20, V34, give-up 4)`.

### Task 12: Proof duty

- [ ] **Step 1: Props.** (`V20`) a machine answer never covers a call whose host differs or which uploads; (`V27`) every push asks; (`V19`) every door `run` has an answer in scope, `local` only for `gitIsLocal` argv.
- [ ] **Step 2: Z3.** "V20 (SPEC-boundary): a machine answer Z3 finds covers only ssh to that machine" (standalone helper).
- [ ] **Step 3: Dafny.** Lemmas `PushAlwaysAsks`, `MarkedAsksAtDoor`, `MachineOnlyThatMachine`; `DoorVerdict` gains the built-in branch. Oma recipe; Decide + 3; README counts.
- [ ] **Step 4: Run:** `bunx tsc --noEmit && bun test test/props.test.ts test/z3.test.ts test/dafny.test.ts`.
- [ ] **Step 5: Commit** `T23 P2.2: built-in door props, Z3 and Dafny lemmas (V19, V20, V27)`.

### Task 13: P2.2 V17 table, live, perf, review

- [ ] **Step 1: V17 table** (commit body): ssh to a host, carded at `aeb7e07` → built-in card, or none after a machine answer (give-up 4); scp/rsync → card every time (none removed); push → card every time (none removed); git fetch/pull → built-in card (once or session) instead of the legacy card (same question, now per exact call); sandbox pin → still no card (unchanged); `git status` → boxed as at `f432068` (unchanged); a relative `scp` operand → refused (tightening).
- [ ] **Step 2: Full suite** with `BASE_ALL=1` (`MOVED = {}`).
- [ ] **Step 3: Live, owner-run (keys; decision 5 marks ssh, scp and push owner-run).** `ssh omarchy-ts uname -a` twice, answered "machine for this session". Pass: one card. `scp README.md omarchy-ts:/tmp/`. Pass: a card. `git push` twice to a local bare remote (`git init --bare /tmp/pg-live/bare.git`, added as a remote in the clone). Pass: two cards. Fallback evidence (implementer runs it): harness scenarios `git-push-twice` (local bare remote, two cards from the scripted answerer), `git-status-local`, `ssh-machine` (a fake `ssh` on the host `PATH` of the harness that prints its argv; one card, then none), `scp-upload-asks`.
- [ ] **Step 4: Perf.** `ssh omarchy-ts true` wall time, 10 runs, owner-run: fails above base + 50 ms median (proposed). Not owner-run: boxed `git status` in the clone through the shim, 20 runs vs base boxed `git status`: fails above base + 10 ms median (proposed).
- [ ] **Step 5: Outside review (Codex)**; fix and commit. Last commit names `(P2.2)`.

---

## P2.3 Plain doors

Depends on P2.1 (and P2.2 for the stacked files). Lands `I.door` (plain), `I.budget` (door calls, provisional numbers), `I.keep` (plain call: once; standing refused), `V19`, `V23` (refused door programs, `serviceKind` start), `V36` (plain door programs in the view), `V25` (plain door: the card says pi-guard cannot know what the program runs), `V27`, `V33` (one answer per exact call), `V34` (host programs only at doors on Seatbelt), `V38`. Ends the herdr dead end (`B25`). Removes `V25`'s check at a plain door (give-up 7). A standing exact call is refused (Override 5).

Between PRs: a socket wall keeps the `f432068` route until P2.4.

Review focus (Gemini): every plain door call asks once (no session answer); the card shows the argv as it will run; an over-budget call is refused with no card; shells, interpreters, build tools and wrappers never reach a door; `herdr pane send-text`/`send-keys`/`run` aimed at pi's own pane is refused; herdr's `hostOnly`/`herdrKind` route is untouched on Linux and with doors off.

### Task 14: Budget

**Files:** create `src/budget.ts`; tests new `test/budget.test.ts`.

- [ ] **Step 1: Failing tests.** `fitsBudget(call)` is false when `argBytes(argv) > BUDGET_BYTES`, `argv.length > BUDGET_ARGS` or an arg holds a byte the card cannot show (NUL, other C0 controls except tab and newline); the refusal text names the limit and the measured value, and suggests nothing that changes the call's meaning (`I.budget`). Tests use the constants.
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

**Files:** create `src/door/plain.ts`; modify `src/door/verdict.ts` (plain branch; budget; pi's own pane), `src/ui.ts` (plain door card: the argv as it will run, the resolved program path, "pi-guard does not know what this program does with its arguments", answers No and Once), `src/door/places.ts` (`herdr` shim from session start; a program's shim added after its first Once), `src/box/boxable.ts` (`doorServed` for herdr, D5), `src/boundary.ts` (`Boundary.doors` lists plain door programs), `extensions/guard.ts` (`/guard keep` lists door calls; `/guard keep <n>` refused with the P1.4 line); tests new `test/door-plain.test.ts`, `test/box-extension.test.ts`, `test/ui.test.ts`, `test/route.test.ts`.

- [ ] **Step 1: Failing tests.**
  1. `herdr pane layout --pane "$HERDR_PANE_ID"` boxed (seatbelt fake, doors ready): routes `box`; one plain card whose argv shows the pane id expanded; Once → runs; the same call again → a new card (plain = once, `KEEP.door`).
  2. `herdr pane list` and `herdr pane read` (`herdrKind` `read`/`screen`) and `herdr pane run` (`act`): all route `box` and ask at the door; with bwrap or doors off they route as at `f432068` (`hostOnly` card, `herdrKind` tags).
  3. `herdr pane send-text`, `send-keys` and `run` with a target equal to pi's own pane (`process.env.HERDR_PANE_ID` of pi, also `--pane` given as that id) → refused with a `V38` line, no card (Open question 13).
  4. Over budget → refused, no card, text names the limit.
  5. `guard-door bash -c x`, `guard-door /usr/bin/env x`, `guard-door npm publish`, `guard-door make`, `guard-door python3 x.py`, a program found only in `./node_modules/.bin` → refused.
  6. Marked session: card even for a call answered Once earlier.
  7. A door call from a script the agent ran (`bash ./run.sh` whose body calls `herdr`) asks like any other (no standing answers exist, so nothing can cover it; Open question 14).
  8. `/guard keep <n>` on a door call: refused with the P1.4 line, nothing written.
- [ ] **Step 2: Implement** as in Files.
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

**Files:** modify `src/box/walls.ts` (`wallAsk` returns `{ kind: "socket"; path; doorOnly?: string }` for an attributed `network-outbound` record whose target is a unix socket path), `src/box/seatbelt.ts` (`(allow network-outbound (remote unix-socket (path-literal p)))` for each session socket, after both denies), `src/box/types.ts` (`BoxPolicy.sockets`), `src/box/policy.ts`, `src/box/state.ts` (socket answers), `src/boundary.ts` (`Boundary.sockets`), `src/ui.ts` (socket card: "the box may talk to <path> for this session: this trusts the whole service behind it", or "run <program> at a door, asked each call", or No), `extensions/guard.ts` (the P1.3 `tool_result` card queue handles the socket kind; "door per call" adds the program's shim and its next call asks at the plain door); tests `test/box-walls.test.ts`, `test/box-seatbelt.test.ts`, `test/box-extension.test.ts`, `test/ui.test.ts`.

- [ ] **Step 0: Probe the record.** Only `remote:*:5432`-shaped targets have been seen for `network-outbound` (`src/box/seatbelt.ts:395`). Under the real profile with a mark, run boxed `nc -U /private/tmp/pg-probe/s.sock` against a listening `nc -lkU`, and record the kernel record's target text in `bench/RESULTS.md`. If it names the socket path, go on. If it does not, the plan's fallback holds: the wall is told (`V32`: a wall naming nothing is never granted), its `V38` text offers only "run <program> at a door, asked each call", there is no session socket allow, and tests 1 and 5 change to match; say so in the commit.
- [ ] **Step 1: Failing tests.**
  1. An attributed `network-outbound` record for `/private/tmp/pg-live/s.sock` → one socket card at `tool_result` (refuse → card → retry, as folders); answer "session" → the next boxed run's profile has one allow naming that path, after both denies; the retry connects with no card (`V33`).
  2. `doorOnly`: `~/.config/herdr/herdr.sock` (and the socket `$HERDR_SOCKET` names, if set), any socket under `policy.ipcHidden`, any `DOOR_HOME/s/*.sock`, `/var/run/docker.sock` and `~/.docker/run/docker.sock`, `~/.colima/**/docker.sock` → the card offers only "door per call" and No (Open question 15).
  3. An unattributed or time-window record → told, no card (`V32`).
  4. bwrap, doors off: a socket wall keeps the `f432068` route.
  5. `/guard keep` lists a socket answered "session"; `/guard keep <n>` refused with the P1.4 line.
  6. `/guard boundary` lists `sockets: <path> (session)` (`V36`).
- [ ] **Step 2: Implement** as in Files.
- [ ] **Step 3: Run:** `bunx tsc --noEmit && bun test test/box-walls.test.ts test/box-seatbelt.test.ts test/box-extension.test.ts test/ui.test.ts`.
- [ ] **Step 4: Commit** `T23 P2.4: socket card at the wall, session allow names one socket, herdr and IPC sockets door only (I.door, I.wall, V20, V21, V36)`.

### Task 19: Proof duty

- [ ] **Step 1: Props.** (`V20`) the socket allows in a profile are exactly the session's answered socket paths; a `doorOnly` path never appears.
- [ ] **Step 2: Z3.** "V20: no socket allow Z3 finds names a door-only socket".
- [ ] **Step 3: Dafny.** Lemmas `SocketAllowOnlyAnswered`, `HerdrSocketNeverSession`. Oma recipe; Decide + 2; README counts.
- [ ] **Step 4: Run** `bunx tsc --noEmit && bun test test/props.test.ts test/z3.test.ts test/dafny.test.ts`; **commit** `T23 P2.4: socket props, Z3 and Dafny lemmas (V20)`.

### Task 20: P2.4 live, perf, review

- [ ] **Step 1: Live.** Outside pi: `mkdir -p /tmp/pg-live && nc -lkU /tmp/pg-live/s.sock`. Ask the agent to run `echo hi | nc -U /tmp/pg-live/s.sock` twice. Pass: one socket card answered "session", no card on the second run, and the server prints both lines. Fallback: harness `socket-session`.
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
5. **Which programs are refused as door programs.** Recommend: shells, interpreters and plain wrappers from the parser's own sets (`SHELLS`, `INTERPRETERS`, `PLAIN_WRAPPERS`), plus the wrappers, launchers, multiplexers and build tools listed in Task 3, `pi` and `guard-door`; resolved by real path; any program the box can write. The lists refuse only and stay incomplete; the card is the last check (`I.door`). **Provisional.**
6. **Door card ↔ P1.3 wall card.** Recommend one card machinery: the door card is a new model in `src/ui.ts` shown through the same `show()` with timeout and signal, in the same queue, logged as a `wall-card` entry with a `kind`, answers in `BoxState` with `crossingKey` keys. The difference is when: a door card shows while the process waits at the socket (D7); a socket card is a P1.3 wall card at `tool_result` (refuse → card → retry), because a refused connect has already failed. **Provisional.**
7. **How the box reaches the socket.** `(allow network-outbound (remote unix-socket (path-literal <sock>)))` after both network denies, the socket in a never-written folder (so no unlink or rebind), the client readable and executable, `PATH` led by the session's shim dir. Measured shape from prototype 2. **Decided provisionally**, tested by Task 2 against real `sandbox-exec`.
8. **Saved rules and pins vs door calls.** At `aeb7e07` a saved allow rule ran `ps`, herdr or ssh on the host without a card (until a boxed run in the session: follow-the-box), and a `settings.sandboxes` pin let ssh to that VM skip the card. Recommend: saved deny rules and hard-deny apply at every door; a saved allow rule never skips a door card (`V27` lists only a card, a standing exact answer or a machine answer; a tightening); a sandbox pin counts as a machine answer for its host, since it is the person's own settings naming that machine (keeps `aeb7e07` behaviour). **Provisional;** owner may want saved rules to answer door calls ("Wider rule only by hand in the rules manager", `I.door`).
9. **herdr shim from session start, or after a first yes.** `I.door` says the client goes first in `PATH` after a plain door is allowed once. Without a shim, the first boxed `herdr` call fails at the socket wall and costs a refuse-card-retry. Recommend the shim from session start for `herdr` (and for `ps`, `pgrep`, `ssh`, `scp`, `rsync`, `git`), after a first yes for any other program. **Provisional.**
10. **A hand-edited `admit` entry.** `V31` says entries change only by `/guard admit`, "⊥ by a file write". With the write refused, reading a hand-edited `admit` key is the only way `ask_user` could work this step. Recommend following the spec by default: `ADMIT_READS_SETTINGS = false` (Task 7), so the key is parsed and shown but not used and the `ask_user` dead end stays until a confirm step exists. The owner may flip it: `pi-guard.json` is the person's settings file, never written by the box or the file tools, like `sandbox: "off"` in the same file. **Provisional.**
11. **Migration of `ATTESTED`.** "Migrates on first load" would be a file write. Recommend a built-in default merged at read time and replaced by nothing (entries add to it). **Provisional.**
12. **What a machine answer covers.** Recommend: `ssh <host> <cmd>` only. `scp`/`rsync` ask every time in both directions this step (the spec only requires uploads to ask; download coverage can come later). VMs as machines (at a VM's socket) wait for the `tart` probe (roadmap unproven item 2). **Provisional.**
13. **A door call aimed at pi's own pane.** Recommend refusing herdr `send-text`, `send-keys` and `run` whose target is pi's pane (`HERDR_PANE_ID` of pi's process). This does not close the typed-input route (tmux, kitty, osascript, a herdr call that names the pane differently); the `§C` Known limit stays. **Provisional.**
14. **"A call from a script asks" with no standing answers.** No standing door answer exists this step, so every door call asks; the predicate "that exact call is a command in the agent's own request" is built with the standing reader, not now (no dead code). **Provisional.**
15. **Sockets that offer only the door.** Spec names the herdr socket. Recommend also the IPC dirs the box already hides (`ipcHidden`: ssh agent, `/var/run`), every pi-guard door socket, and docker sockets (root-equivalent). **Provisional.**
16. **A confirm step that holds.** Recommend Task 21's Touch ID prototype as the owner's decision; fallback for a Mac without Touch ID: LocalAuthentication's device-password sheet (a GUI sheet, not pi's terminal; weaker against an agent with Accessibility rights). Until then every standing write is refused. **Blocking for standing answers only** (no task in this plan waits for it).
17. **Budget numbers.** Recommend the provisional constants of Task 14 (4096 bytes, 64 args for a door card), replaced from the `T13` report. **Provisional.**
18. **Built-in door answer scope.** `I.keep` allows "once, session" for a built-in door call (not push); `KEEP` had no row. Recommend a `builtin` crossing kind with `card: "session"`, keyed by the exact argv. **Provisional.**
19. **How herdr's `hostOnly` / `herdrKind` route coexists until `T27`.** Recommend (D5): leave `HOST_ONLY`, `hostOnly`, `herdrKind` and its tags in place (Linux, doors off, `/guard off` and a session whose box is off use them unchanged; `T27` deletes them). On Seatbelt with doors ready, `doorServed` makes `outsideReason` skip only the commands a door serves, including herdr's `net` (screen) and `remote-exec` (act) tags, so the call routes `box` and herdr reaches the host only through its plain door. Tags stay, so decisions and `MOVED = {}` stay. `state.related` and follow-the-box keep guarding the routes not boxed (`V33`). **Provisional.**
20. **The door process.** Recommend D8: no shell, stdin closed, an env allowlist (`SSH_AUTH_SOCK` for built-in doors only, `HERDR_*` for herdr only), `cwd` a fixed empty folder (git: the repo, after `gitPreflight`), its process group killed when the call ends. **Provisional.**

## Contradictions found while planning

- Admit list place: `SPEC-decidable.md` `I.admit` says `~/.pi/agent/pi-guard/ ?`; the roadmap says the `admit` key of `~/.pi/agent/pi-guard.json`. This plan follows the roadmap (the spec marks its path `?`).
- Roadmap P2.1 Files names `bin/guard-door` as the client, which reads as a tracked file; it must be compiled (perf gate), so the tracked file is `door/guard-door.c` and the binary lives under `DOOR_HOME`.
- Roadmap P2.1 Unit "every deny precedes every allow" contradicts `V37` (never denies after every allow). Open question 4.
- Roadmap P2.2 and P2.4 standing answers (machine, socket) and P2.5's "`ask_user` works once admitted" conflict with Override 5 (no standing write); their Results are cut back to the session scope and to the refusal hint.
- Roadmap P2.5 "the current `ATTESTED` entry migrates on first load" is a write without a confirm; Open question 11.
- The task brief places `serviceKind` in `src/effects.ts`; it is in `src/admit.ts:157` (`herdrKind` is in `src/effects.ts:1271`, `HOST_ONLY`/`hostOnly` in `src/box/boxable.ts:27`).
- `V31` "⊥ by a file write" vs a person's hand-edited settings entry; Open question 10.
