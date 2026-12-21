# Dafny proofs

The files in this directory are Dafny models of pi-guard's rule checks, with proofs that hold for every input. The property tests and the Z3 oracle only sample inputs. Nothing here runs in the extension.

| File | Models | Verified |
|---|---|---|
| `Glob.dfy` | `globRe()`, `literalPrefix()` and `globContains()` in `src/rules.ts` | 13 |
| `Rules.dfy` | `matches()`, `contains()` and `flagHits()` | 19 |
| `Decide.dfy` | `checkS3()`, `prepareSave()` with the S2 check, the verdict order of `analyse()`, `owedOf()`, the exact-rule narrowing of `keptExactly()`, tool admission (`admitTool()` over the admit list of `admitList()`, SPEC-decidable `V31`, `T23`), and when kept answers are written (`commitKeeps()`, `finishBox()` not-run), that a never-written path is never covered (`projectFileReview()`, `neverWritten()`), the bash route of `bashRoute()` in `src/route.ts` (SPEC-boundary `V34`), the wall card of `askFromFacts()` and `stillAsked()` in `src/box/walls.ts` (SPEC-boundary `V32`, `V33`, `V37`), the door verdict of `doorFromFacts()` in `src/door/verdict.ts` (SPEC-boundary `I.door`, `V19`, `T23`), the built-in door verdict of `builtinFromFacts()` in `src/door/builtin.ts` (SPEC-boundary `V19`, `V20`, `V27`, `T23` P2.2), the door budget of `fitsBudget()` in `src/budget.ts` with the plain door's facts (SPEC-decidable `I.budget`, SPEC-boundary `I.keep`, `T23` P2.3), and the socket card and profile allows of `socketFromFacts()` and `socketAllowFromFacts()` in `src/box/sockets.ts` (SPEC-boundary `V20`, `V32`, `I.door`, `T23` P2.4), the jobs opt-in of `analyse()` with the job route of `bashRoute()` (SPEC-decidable `V23` at `T24`, SPEC-boundary `I.job`), and the door-job verdict of `doorJobFromFacts()` in `src/door/job.ts` (SPEC-boundary `I.job`, `I.keep`, `V23`, `T24` P3.2) | 72 |

## Run the proofs

Install Dafny 4.11. Then run, from this directory:

```sh
dafny verify Glob.dfy
dafny verify Rules.dfy
dafny verify Decide.dfy
```

Each run prints `Dafny program verifier finished with N verified, 0 errors`. N is the count in the table. No CI job runs the proofs. Run them by hand after you change a modelled function.

## What is proved

A call is the feature record that `features()` in `test/z3/encode.ts` builds. In `Rules.dfy` it is the datatype `Call`. Facts from the effect table are free fields of `Call`. These facts are `dynamic`, `ambiguous`, `netTag`, `privileged`, `onceOnly`, `protW`, `remoteRO` and `pathProt`. A subject in `Decide.dfy` also carries `neverW` as a free field. So every theorem holds for each combination of them, including combinations that no parsed command produces.

| Lemma | File | Statement |
|---|---|---|
| `ContainsSound` | `Glob.dfy` | If `Contains(a, b)` and `b` matches a path, then `a` matches that path. |
| `ContainsSound` | `Rules.dfy` | If `Contains(a, b)` and rule `b` matches a call, then rule `a` matches the call. A saved rule is never wider than the rule shown on the card. |
| `HardDenyNeverAllows` | `Decide.dfy` | A call that hard-deny or the secret-read monitor blocks is never allowed. |
| `DenyPrecedence` | `Decide.dfy` | A call that a deny rule matches is never allowed. If its path resolves, it is denied. |
| `AskPrecedence` | `Decide.dfy` | A call that an ask rule matches is never allowed. |
| `SaveFacts` | `Decide.dfy` | A save leaves the store unchanged, or appends one allow rule. The shown rule contains the new rule (S2), and the new rule matches the approved call (S1). |
| `SaveNeverWidens` | `Decide.dfy` | After a save, each subject of an allowed call was covered before, or the shown rule matches it. The one exception is a subject that only changes directory, on the shown rule's host. |
| `OwedNeverDropped` | `Decide.dfy` | A call that is not allowed owes a denial or a human review (SPEC-decidable `V19`). |
| `OwedDenialIsDecided` | `Decide.dfy` | An owed denial is a decided denial, and an allowed call owes nothing. |
| `RulesOweFirst` | `Decide.dfy` | A deny rule owes a denial whatever the monitor says (`B23`); an ask rule owes at least a review. |
| `WholeOrNothing` | `Decide.dfy` | A call that is not allowed stays not allowed when more subjects join it (SPEC-decidable `V18`). |
| `NarrowingOnlyRemoves` | `Decide.dfy` | With exact rules narrowed (`DecideN`), every allowed call was allowed before, and denials are unchanged (SPEC-decidable `V20`, `V17`). |
| `GrantCoversOnlyItself` | `Decide.dfy` | An exact rule with a grant covers only the call it was saved from. |
| `LegacyExactKeepsFlags` | `Decide.dfy` | An exact rule saved before grants covers only calls whose flags are its saved flags as a set, with no `=value` and no environment assignment or export (`legacyUnseen`). |
| `OwedNNeverDropped` | `Decide.dfy` | Under narrowing, a call that is not allowed still owes a denial or a review. |
| `NeverWrittenNotAllowed` | `Decide.dfy` | A call with an edit or write of a never-list entry (`neverW`, from `neverListEntry()` in `src/box/policy.ts`: never written, paths pi loads code from included, or never read) whose path resolves is denied and owes a denial, whatever the rules, grants or built-in policy say (SPEC-boundary `V37`, `I.never`, `T22`). |
| `NeverWrittenOnlyRemoves` | `Decide.dfy` | The never-written fact only removes coverage: a subject covered with it is covered without it (SPEC-decidable `V17`). |
| `UnsupervisedRefused` | `Decide.dfy` | A call whose lifetime is refused (`LifeRefused`: a lifetime form other than a job form, `outlivesOther`, or a job form with jobs off; from `lifetimeWhy()` and `jobFormWhy()` in `src/admit.ts`) is denied whatever the rules or grants say, and owes a denial, never a review (SPEC-decidable `V23`; restated at `T24`). |
| `RemoteLifetimeRefused` | `Decide.dfy` | A lifetime form in a remote script, a service start or `setsid` (`outlivesOther`) is denied and owes a denial whatever `jobsOn` says (`V23` staging, `T24`). |
| `JobsOffAsBase` | `Decide.dfy` | With jobs off, `DecideN` and `OwedOfN` equal the `9c73fae` model, where every lifetime form was refused (`T24`). |
| `JobFormForegroundVerdict` | `Decide.dfy` | With jobs on and no other lifetime form, a job form gets the verdict and the debt of the same call without it: only its lifetime moves (SPEC-boundary `§C` give-up 5, `T24`). |
| `JobNeverLegacy` | `Decide.dfy` | A job's call (`BashRoute` with `job`) never takes the `aeb7e07` route; without Seatbelt, paused, not configured, box off, no UI, with an outside reason or a wall it is `Block`; approved it is `Box` or `Block` (SPEC-boundary `I.job`, `V34`; review G1 F2). |
| `NotReviewedRefused` | `Decide.dfy` | Only pi's own `read`, `grep`, `find`, `ls` (admitted) and `bash`, `edit`, `write` (gated), or a tool an entry of the admit list admits, get through `AdmitTool`; a tool that is neither built-in nor admitted by an entry is refused, never gated; `job_run` is refused whatever the list says (`V23`); an admitted (ungated) tool is never `bash`, `edit` or `write`. |
| `AttestedOnlyInRole` | `Decide.dfy` | A tool an entry admits takes that entry's role, which fits its name: gated only for `bash`, `edit`, `write`, plain for no gated name, never `job_run` (SPEC-decidable `V31`). `ListAdmitFrom` is its helper: a non-refused `ListAdmit` names an entry that admits the tool, in the role given. |
| `PlainNeverGated` | `Decide.dfy` | A plain-role entry never gives `Gated`, and `Gated` comes only from a gated-role entry for a `GATED` name (SPEC-decidable `V31`, `T23` P2.5). |
| `NotRunNeverStarted` | `Decide.dfy` | A boxed run that waited is reported as having run only after its go-file said go, and only if no release failed, no wait gave up and nothing stopped it (SPEC-decidable `V22`). |
| `KeptOnlyAfterRun` | `Decide.dfy` | Kept answers are written all or none, and none unless the call ran: a refused, aborted or not-run call leaves the store unchanged (SPEC-decidable `V21`). |
| `ClearKeepsLaterRead` | `Decide.dfy` | A taint clear given on a card leaves the taint when a secret was read after the card was shown (SPEC-decidable `V21`). |
| `AllowBoxableNeverHost` | `Decide.dfy` | On Seatbelt, with the box working and the guard on, an allowed bash call that needs neither the network nor a host program and never hit a wall is routed `Box`, never to the host (SPEC-boundary `V34`, `T22`). |
| `LinuxLegacy` | `Decide.dfy` | Without Seatbelt, under `/guard off`, with the sandbox not set up, or with a box that does not work this session, every verdict keeps the `aeb7e07` route (`Legacy`). |
| `ApprovedNeverHost` | `Decide.dfy` | On Seatbelt with the box working and the guard on, an approved card never sends a boxable call to the host: it is routed `Box`, or `Block` for a denial (SPEC-boundary `V34`; Gemini review of P1.2, finding 13). |
| `DeniedNeverHost` | `Decide.dfy` | A denial that is not the monitor's is `Block`, and no denial takes the `aeb7e07` route while the box works (finding 13). |
| `GrantOnlyAttributed` | `Decide.dfy` | A wall card (`WallAsk`, from `askFromFacts()` in `src/box/walls.ts`) grants only from an attributed, absolute write record that an answer may open; a folder only outside the session folders and when offerable, an exact path only inside one (SPEC-boundary `V32`, `I.wall`). |
| `OfferNeverContainsNever` | `Decide.dfy` | Over paths as components, no folder a card offers is `/`, the home folder or above it, a session folder's ancestor, or holds a never entry; each offer is the target's holder or one step wider (SPEC-boundary `V37`). |
| `AnsweredNotAskedAgain` | `Decide.dfy` | After a session answer or a refusal of a key, that key is not asked again, and answers only remove questions (SPEC-boundary `V33`, `stillAsked()`). |
| `DoorNeedsMember` | `Decide.dfy` | A door call whose run is not one of this session's calls in flight is refused (`DoorVerdictOf`, from `doorFromFacts()` in `src/door/verdict.ts`; SPEC-boundary `I.door`, `T23`). |
| `NoShellDoor` | `Decide.dfy` | A refused door program (shell, interpreter, wrapper and the rest, by name or by real path), a program the box can write, a relative, guard or never-list argument, hard-deny, a saved deny rule and a service start are refused whatever the answers (`I.door`, `V23`). |
| `DoorOwed` | `Decide.dfy` | A door call runs only with an answer in scope and never in a session marked by a secret read; without an answer it asks (SPEC-boundary `V19`). |
| `DoorJobAlwaysAsks` | `Decide.dfy` | A door job (`DoorJobOf`, from `doorJobFromFacts()` in `src/door/job.ts`) is a card or refused, never a run: no answer in scope and no mark changes its verdict; any plain-door refusal is a door-job refusal; a card needs the run in flight, a plain door call, a person, jobs ready and a key not refused (SPEC-boundary `I.keep` door job once, never standing; `I.job`, `V33`, `T24` P3.2). |
| `DoorJobRefusedSetid` | `Decide.dfy` | A setuid or setgid program, a program that puts itself in a sandbox, and `tart run` while `TART_RUN_JOB` is off are refused as door jobs before start, whatever the answers (SPEC-boundary `I.job`, `V23`, `T24` P3.2). |
| `PushAlwaysAsks` | `Decide.dfy` | A git push that reaches the host is asked or refused, whatever session, machine or pin answer exists (`BuiltinVerdictOf`, from `builtinFromFacts()` in `src/door/builtin.ts`; SPEC-boundary `V27`, `T23`). |
| `MarkedAsksAtDoor` | `Decide.dfy` | In a session marked by a secret read, a built-in door call runs without a card only as a local exec, which stays in the box (`I.door`). |
| `MachineOnlyThatMachine` | `Decide.dfy` | A machine answer runs a call only when the machine fact holds (ssh to that destination, a remote script pi-guard can read), never a push, a marked session, a must-ask call or an unreadable script; every built-in run names its answer in scope (SPEC-boundary `V20`, `V19`). |
| `OverBudgetRefused` | `Decide.dfy` | A door call over the budget (`FitsBudget`, with the limits passed in from `src/budget.ts`) is refused at every door whatever the answers, and at a built-in door unless it is a local exec that stays in the box (SPEC-decidable `I.budget`, `T23` P2.3). |
| `PlainOnceOnly` | `Decide.dfy` | A plain door call never runs on an earlier answer: it is a card (answered Once, that call runs) or refused; a herdr call into pi's own pane is refused (SPEC-boundary `I.keep`, `I.door`, `V19`; review F9). |
| `SocketAllowOnlyAnswered` | `Decide.dfy` | Every socket allow a profile carries (`SocketAllows`, from `socketAllows()` in `src/box/sockets.ts`) names a socket answered for the session that is neither door per call nor door only, and every such answer is allowed (SPEC-boundary `V20`, `T23` P2.4). |
| `HerdrSocketNeverSession` | `Decide.dfy` | A door-only socket (herdr, IPC, docker, tmux, pi-guard's own, hidden or never listed; `socketDoorOnly()`) is never offered nor allowed for the session, whatever the answers; a record without this run's mark gets no socket card (`SocketAskOf`; SPEC-boundary `V32`, Open question 15). Conditional: the lemma takes `doorOnly` as a free fact, so it holds for a real socket only as far as `socketDoorOnly()` classifies the endpoint rightly; that classification is checked by `test/sockets-oracle.test.ts` against an independent table of forbidden endpoint families with generated spelling, link and environment variants (Codex P2.4 review #11). |
| `MustAskAsks` | `Decide.dfy` | A built-in door call that a saved ask rule matches, or whose host, operand or URL came from third-party text (`mustAsk`), is asked or refused whatever pin, machine or session answer exists (Codex review of P2.2, F14). |
| `S3Disjoint` | `Decide.dfy` | An allow rule that S3 accepts never matches a write to a protected path, a disk tool, or `dd`. If the rule takes extra arguments, it never matches a flag that hits a recursive or force option. The exception is `rm`, `chmod`, `chown`, `chgrp` and `find` under a confined path glob. |

## What is assumed

- The model is only as good as its match with the TS. `test/dafny.test.ts` compiles the models to JavaScript and compares them with the TS on generated cases. See [Check the TS against the model](#check-the-ts-against-the-model).
- `Glob.Contains` leaves out the `..` check of `globContains()`. The check only makes the TS reject more, so soundness still holds for the TS.
- `confined` is a parameter of `CheckS3`. The model does not compute it, so it can't prove that a confined glob keeps `rm -rf` away from paths outside it. Hard-deny still runs before any rule.
- `RemoteReadonlyWrites` assumes that `remoteReadonly()` rejects every write. `test/host.test.ts` tests that. No lemma proves it.
- The effect table itself is not proved. A wrong fact, such as a write tagged read-only, passes every proof.

## Check the TS against the model

A proof can pass while the TS differs from the model. `Glob.dfy` let `**` match a newline and passed, while the TS `**` did not match one. `test/dafny.test.ts` closes that gap:

1. `test/dafny/build.ts` runs `dafny translate js` on `Decide.dfy`. It writes `test/dafny/build/model.cjs`, which git ignores.
2. `test/dafny/model.ts` converts TS rules and features to the Dafny datatypes.
3. The test compares `matches()`, `contains()`, `checkS3()`, `prepareSave()`, the deterministic verdict of `analyse()` (against `DecideN`, with exact rules narrowed, jobs on and off, lifetime forms generated), `bashRoute()` (with `job`), the wall card of `askFromFacts()` (against `WallAsk`), the door verdict of `doorFromFacts()` (against `DoorVerdictOf`), the door-job verdict of `doorJobFromFacts()` (against `DoorJobOf`, every one of the 2^24 fact combinations), the built-in door verdict of `builtinFromFacts()` (against `BuiltinVerdictOf`) and the socket card of `socketFromFacts()` with `socketAllowFromFacts()` (against `SocketAskOf` and `SocketAllowed`) with the model on generated cases.

The test builds the model when it is missing or older than a `.dfy` file. It fails if no `dafny` binary is found. Set `DAFNY` to point at one. `bun test test` runs 2000 cases. `bun run test:dafny` runs 10000.

The only allowed mismatch is the `..` case above, where the TS says false and the model says true. Any other mismatch fails the test.

## Holes the proofs found

Each hole is fixed in `src/`, with a regression test under `test/`.

- `globContains("/x//**", "/x/foo")` returned true.
- A `readonly` rule with tool `*` matched every edit and write.
- `**` in a glob did not match a newline, while `*` and `?` did. So `globContains("/x/**", "/x/*")` was true, but `/x/a\nb` matched only `/x/*`.
- Hard-deny and deny lists read flags by exact text. `rm --recur -f /`, `rm -r9 /` and `git push --force-w` got through. `flagHits()` in `src/effects.ts` now reads flags as getopt does.
- `checkS3()` had no danger flags for `chgrp`. It also filtered danger flags with an exact match, so an allow list of `["-rf"]` kept `rm -rf /`.
- An allow rule for `git push *` matched `git push origin +main` (force) and `git push origin :old` (delete). Allow rules now never match a push with a `+ref` or `:ref` refspec.
- `?` in a glob read half of a character outside the Basic Multilingual Plane. The differential test found this one.

## Change a model

If a proof needs a model change, make the same change in the TS, in `Encoding.parts()` in `test/z3/encode.ts`, and in `src/rules-z3.md`, all in one commit. Then run `dafny verify` on each file, `bun run test:dafny` and `bun run test:z3`.

Dafny constructor names clash across imported modules. That is why `Decision` uses `Allowed`, `Asked` and `Denied`.
