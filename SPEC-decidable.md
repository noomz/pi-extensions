# SPEC: pi-guard decidable requests (per-unit decisions, exact grants, every door)

Approach + rationale: `docs/superpowers/plans/2026-12-15-pi-guard-per-unit-decisions.md` (approved 2026-12-15; 8 Codex reviews, last APPROVE WITH CHANGES). Format: `FORMAT.md`. Ids continue `SPEC.md` (`V16`, `T7`, `B19`) and stay unique across both files. Names marked `?` are proposed, to confirm at build.

## §G

`pi-guard` prevents bad outcomes from prompt attack, model mistake, unknown bug, human mistake with human hands-off: `⊥` ask a question nobody can answer; undecidable request → refuse, not ask; `⊥` less protected than today.

## §C

- Repo package: `pi-guard/` (TypeScript ESM, Bun, `@earendil-works/pi-coding-agent`). Baseline commit `e460480`.
- Verification (run from `pi-guard/`): every task ! `bunx tsc --noEmit` exits 0 AND its targeted `bun test ...` exits 0. Final task: `bunx tsc --noEmit && bun test test`. Dafny lemmas ! verified separately (`proofs/README.md`); `bun test test` does not verify them.
- Each task that changes behaviour ! extends `test/props.test.ts`, `test/z3.test.ts`, `proofs/Decide.dfy` for its cited `§V` in the same task.
- Two task kinds. Tightens (`T8`..`T12`): ship when proved. Removes questions (`T13`..`T16`): ship only after `T13` shadow shows `V17` holds.
- Whole-request checks unchanged and first: `hard-deny`, deny rules, monitor (`B23`), ask rules, provenance, script race, `script-changed`, git-review eligibility (`src/decide.ts:310-354`, `src/git-review.ts`).
- Decisions (owner, 2026-12-15):
  - `job_run` refused in guarded session until `pi-bg` supervises jobs.
  - Card → box replacement already in force (Jev/fallback ask, boxable → boxed, no card); widening it = optional, decided on `T8` data.
  - Learning = offer only; history `⊥` grant.
  - Host = trust (kept answer), `⊥` containment.
  - Exact grant = separate type beside `Rule` (like `ScriptEntry`); `Rule`, `matches`, `contains`, `overlaps`, `conflicts` in `pi-guard/src/rules.ts` + `proofs/*.dfy` stay closed (`SPEC.md` `V14`).
  - Exact `Rule` saved before grants (no `SavedRule.grant`) → narrowed in decide, `rules.ts` untouched: `pi-guard/src/grants.ts` `keptExactly` ! call flags = saved flags as set, `⊥` `=value`, `⊥` env assignment or earlier export (`legacyUnseen`).
  - Box home build caches (`~/.cache`, `~/Library/Caches`, ...) `⊥` writable, whichever route allowed the run (take the lower, `V26`; `src/route.ts` `BOX_CACHES`).
  - `I.lifetime` absent today (`pi-bg` records wrapper exit only) → `job_run` refused; contract needed only to admit it later (`T11`).
  - Every bash `&` refused; trailing `wait` `⊥` proof of join, exception dropped (`T11`).
  - Kept answers saved at run end (2026-12-16, `T12`): pi gives `⊥` start signal between guard answer and tool start (`tool_execution_start` fires before `tool_call` hooks) → start proved only by `tool_result`; saved iff status `ran`, in one step, all or none (`pi-guard/src/keep.ts` `commitKeeps`). Esc after start (`aborted`) → nothing saved.
  - Tool not built-in (`sourceInfo.path` ≠ `builtin:<name>`) → refused until reviewed: MCP tools, `codemode`, `tool_search`, `powershell`, `pi-bg` `job_*`, any extension tool (`pi-guard/src/admit.ts` `admitTool`).
  - Every identifiable lifetime form refused, `/guard off` too: `&`, `nohup`, `setsid`, `disown`, coproc, `sudo -b`, process substitution, same forms in plain ssh script (`lifetimeWhy`).
  - Service / session / scheduler verbs (2026-12-16, `serviceKind`): start or schedule → refused; stop / reload / remove → normal pipeline; unclassified verb, every `busctl` / `gdbus` / `dbus-send` → forced card (no rule, Jev, box); `/guard off` → stop + unclassified via normal pipeline.
  - Tool admission also by attested package (2026-12-16, `B24`): tool whose pi-assigned `sourceInfo` (pi sets it, `⊥` agent / extension) names package in `I.admit` table, `scope: "user"`, `origin: "package"`, `path` = `<agent dir>/npm/node_modules/<pkg>/index.ts` → admitted in role table gives its name. Package already runs in pi process → admitting its reviewed tools grants `⊥` authority beyond loading it. Per-version hash rejected (upkeep, `⊥` gain in-process).
  - Box walls and routing from live feedback (2026-12-16, `B25`-`B27`): `ps`, `pgrep`, `herdr` lists / status stay questions (`V17`): never boxed (`hostOnly`), card; saved rule answers it only until a boxed run in the session, then card again (follow-the-box held, `⊥` unboxed run without person). Read-only `ps` / herdr lists (no card) deferred to `T14`..`T16` batch after `T13` shadow. Sandbox reaching herdr socket rejected: server types into other panes → full escape.
- Non-goals:
  - Run part of a request.
  - Tell agent any part of a refused request is approved.
  - Weaken `hard-deny`, monitor, provenance.
  - No-write box (parked).
  - History as classifier input.
- Known limits (document in `pi-guard/README.md`):
  - Foreground program may leave children after tool returns (`extensions/guard.ts:775-785`, `README.md:270`); `V23` interim only until descendant supervision exists.
  - Box read denial differs by backend (`src/box/seatbelt.ts:151-155,228-230`, `src/box/bwrap.ts:65-80`, `src/box/policy.ts:54-55,145-155`); non-secret-named sensitive data readable in box; rollback cannot restore `.env*`, `node_modules`, build output, files > 10 MB.
  - Refusal may be final: no semantics-preserving readable form → work done by human or not at all.
  - Pin covers entry file only (`SPEC.md` Known limits).
  - Exact `Rule` saved before grants `⊥` checks `cwd`, redirects, flag order; only a fresh exact save (`ExactGrant`) keeps them.
  - Exact save for command whose alt copies run in two `cwd`s keeps one `cwd` → identical request asks again (safe; UX follow-up).
  - `V23` refusal covers forms named from parse only: unreadable script (`bash -lc`, `zsh -c`, `eval`) containing `&` → card, not refusal.
  - Self-daemonizing foreground program (forking dev server, leftover watcher) outlives call uncaught until descendant supervision.
  - `busctl` / `gdbus` / `dbus-send` card can start a unit (`StartUnit`) if person approves; card is the only guard there.
  - Kept answer covers only its own call until that call ends: later calls of same batch decided as if answer not given (new rule / pin `⊥` covers, cleared secret mark holds, allowed egress host still checked, vouched value still third-party) → identical second call gets own card (safe; `T12`).
  - Card-time store / monitor rebuilt before `tool_result` (`setup()` on cwd change) → staged answers dropped with warning, `⊥` written into stale store (`T12`).
  - Folder grant that cannot be written: approved call runs once, grant `⊥` kept, warning at run end (before `T12`: call blocked at card).
  - Pre-existing: `planOffers` dedupes rules by JSON, `extensions/guard.ts` save loop pairs `rules[i]` with `plan.uncovered[i]` → for `a; a; b` rule `b` paired with `a`, S1 refuses save (fails closed).
  - Hostile update to attested package not caught (runs in pi process anyway; `V31`).
  - `pi-better-sandbox` sandbox On → pi-guard box nested in its `sandbox-exec`: untested on macOS.
  - `job_run` refused until `pi-bg` provides `I.lifetime`; `~/.pi/agent/AGENTS.md` (Mac, oma) still sends agent to `job_run` → must say foreground `bash`.
- Side note, unchecked (first read of `claude-skills/SPEC-handoff-receipt.md` §G-§I only, 2026-12-15): compat with `handoff-receipt`. (a) its `I.auth.decision` = `allow | ask | deny` has no value for `refuse-undecidable` or contained-no-card; (b) its grant receipt is written at the card answer, while `V21` saves grants only after verified start; (c) `I.admit` ! admit any LLM-callable tool its pi extension registers (only `/receipts` command seen); (d) unknown whether its pi adapter reads `pi-guard` log entries, whose shape `T8` changes.
- Open (resolve before the citing task starts): budget numbers (`T13` → `T14`). [`I.lifetime` resolved 2026-12-15: absent today → `job_run` refused, see Decisions]

## §I

### `I.record` (`pi-guard/src/log.ts`)

- Per unit: `programs`, `cwd`, `host?`, `file?` (code it runs), `role` (`rule` | `readonly` | `needs`), matched rule id.
- Per card: text shown, answer, `askMs`; `cancelled` ≠ `refused` (today both logged as denial: `src/ui.ts:808-811`, `src/log.ts:60-63`).
- Per request: `owed` (`I.owed`), route, retry correlation id, saves actually written, terminal status (`ran` | `aborted` | `not-run`), why a box did not start, deferred checkpoint failure as own field.
- `outcome: "block"` when a boxed call did not run (today `allow`).
- Programs `⊥` deduplicated (today `src/log.ts:84`).

### `I.request` (`pi-guard/src/request.ts` ?)

- `Request = { text, tool, units: Unit[], cwd, lifetime: "returns" | "outlives", parsedOk }`.
- `Unit` = one pipeline (shared `pipeId`) or one simple command, with resolved `cwd`, `host?`, `file?`; all `alt` copies of a command ∈ same unit.
- Built from `ParseResult.commands` (`src/parse.ts:93-107`); `cwd` from the call's own input, `⊥` assumed `ctx.cwd` (`extensions/guard.ts:798,855,907,919,997`).

### `I.owed` (`pi-guard/src/decide.ts`, `pi-guard/src/gate.ts`, `pi-guard/extensions/guard.ts`)

- `Owed = { denied, review: "none" | "human" | "classifier" | "containment", containment, lifetimeOk }`, computed once on whole request, carried unchanged to run.
- Sources ! include history and lifecycle, not only `decide.ts`: saved ask rule, provenance, `script-changed`, git change, irreversible / leaves machine, failed endpoint verification (`src/decide.ts:435-438`), monitor decision surfaced as card (`extensions/guard.ts:1071-1078`), follow-the-box and wall history (`src/box/run.ts:48-58`), whole-request classifier verdict.

### `I.route` (`pi-guard/extensions/guard.ts`)

- Lifecycle effects keyed on request, `⊥` on verdict stage: active-script registration (`:860-870`), scratch ownership (`:872`), follow-the-box / post-box cards (`src/box/run.ts:50-57`), cache write authority (`src/box/policy.ts:134,169`; take the lower), writer tracking.

### `I.grant` (`pi-guard/src/grants.ts` ?, beside `Rule`; `pi-guard/src/offers.ts`, `pi-guard/src/store.ts`)

- Exact grant matches: ordered args, flags with values, redirects with semantics (`>` ≠ `>>`), `cwd`, `host`. Unrepresentable (dynamic, unresolved) → no save offered.
- Staged per request; committed in one step after verified start: rules, script pins, egress, wall grants, folder grants, provenance vouches.
- Taint clear applies only to history the person reviewed.

### `I.admit` (`pi-guard/src/decide.ts` `GATED_TOOLS`, `pi-guard/extensions/guard.ts:829-833`)

- Admission by reviewed tool identity + capability. Unknown implementation → refuse. Built-in readers and bounded helpers (`read`, `grep`, `find`, `ls`) admitted. Built-in shell runner other than `bash` → gated or refused. Extension replacing a built-in by name ≠ the built-in.
- `job_run` → refuse. Bash `cmd &`, `nohup`, `setsid`, `disown` → refuse. Trailing `wait` alone `⊥` proof of join (`sleep 60 & exit 0; wait`; `src/parse.ts:1353-1358`).
- Attested packages (`V31`): `pi-better-sandbox` — `source` `^npm:pi-better-sandbox(@\S+)?$`, `scope: "user"`, `origin: "package"`, `path` = `<agent dir>/npm/node_modules/pi-better-sandbox/index.ts`. `read` → admitted reader; `bash`, `edit`, `write` → gated as built-in (same decide / gate / box / record path); `run_application` (use `bash`), `process_list` (use `bash ps`), `apply_patch`, any other name → refused. Any fact mismatch (other path, `scope: "project"`, other source, `origin` ≠ `package`) → refused as unknown tool.

### `I.lifetime` (`pi-bg`, outside this repo)

- Supervised job ! provides: trusted start acknowledgement, what ran and actual `cwd`, end of job AND all descendants, recovery after restart. Absent today (`../pi-bg/src/index.ts:194-221`).

### `I.budget` (`pi-guard/src/budget.ts` ?)

- Fixed limits, same for every tool and host: total expanded commands, commands per pipeline, bytes shown incl. code the request runs. Independent of saved rules. Applies to requests that would otherwise be asked.
- Over budget, `parsedOk === false`, opaque remote script, or unbounded unreadable code → `refuse-undecidable`.
- Refusal message names an alternative only when semantics-preserving; `⊥` drop ssh options; `⊥` split pipeline; `⊥` script-wrapping hint (`src/suggest.ts`).

### `I.card` (`pi-guard/src/ui.ts`, `pi-guard/src/context.ts`)

- One unit per card, with place (`cwd`, `host`) and stated effect; covered units collapse to a count.
- Classifier action = uncovered units, covered units as context; result ≤ whole-request verdict.
- Agent-written file not containable → `⊥` run on card approval alone (`V25`).

### `I.learn` (`pi-guard/src/offers.ts`, `pi-guard/src/store.ts`)

- Repeat of a lossless-identical approved invocation (`I.grant` representation) → card offers exact kept answer; separate gesture from approve; states coverage; dismissed → not shown again.
- Past explicit refusal of same invocation → `allow` becomes `ask`; resubmitted refused invocation asked once.
- Local matching; per project, per session; nothing added to classifier input; agent not told why.

### `I.shadow` (`pi-guard/src/log.ts`, `pi-guard/bench/`)

- Logs proposed pipeline result beside actual: verdict, effective authority (read / write / reach), lifecycle effects. No action taken.

## §V

- `V17`: Never less protected. `∀` request denied at baseline `e460480` ! denied. `∀` review given at baseline ! kept, or replaced by kernel-enforced local containment with undo and no network, interactive session only, case named in `§C`. `∀` request blocked at baseline for lack of UI ! blocked. Compared as effective authority (read / write / reach), not verdict alone.
- `V18`: Whole or nothing. `∀` request ! runs as submitted or not at all; `⊥` unit run, approved, or promised alone; any unit refused → request blocked, agent told which unit, nothing kept.
- `V19`: Owed first, never dropped. `I.owed` computed on whole request before any route. Containment and coverage may remove a question; `⊥` remove denial or owed review. Whole-request classifier `deny` stands even if boxable. Whole-request `ask` `⊥` becomes `allow` by judging a part. Saved ask rule ! card even with zero uncovered units (`test/gate.test.ts:67`).
- `V20`: A kept answer means what was shown. `∀` saved grant ! matches only invocations equal in ordered args, flag values, redirects, `cwd`, `host`; e.g. rule from `npm publish --dry-run` `⊥` matches `npm publish` (today matches: `src/rules.ts:146-149`). Unrepresentable → nothing saved.
- `V21`: Authority provisional until run starts. `∀` request ! all kept answers saved in one step after verified start, or none; refused or aborted request saves nothing; observations between answer and start preserved (`extensions/guard.ts:613-616`, `src/monitor.ts:127-135`).
- `V22`: No record of allowed without a run. Containment cannot be set up (incl. deferred checkpoint, `src/box/run.ts:253-268`) → abort + fresh gate; `⊥` release writable box without baseline; logged `block` / `not-run`; `⊥` double execution.
- `V23`: Every door. `∀` tool call ! admitted per `I.admit` or refused; `⊥` pass-through of unknown tool. Identifiable unsupervised lifetime → refuse; `⊥` human exception. Interim guarantee only (see `§C` Known limits).
- `V24`: Contained means enforced. Only kernel-enforced local box with undo and no network counts as containment; host, human declaration, past approval `⊥` containment; network-enabled run `⊥` contained.
- `V25`: Reviewed code is the code that runs. Guard cannot guarantee reviewed bytes = executed bytes incl. imports → contain or refuse; `⊥` uncontained run justified by showing the file.
- `V26`: Protection belongs to request, not route. `∀` lifecycle effect in `I.route` ! identical whichever stage allowed the request.
- `V27`: `⊥` unanswerable question. `∀` request needing a human ! each card readable per `I.budget`; else `refuse-undecidable`. Budget independent of saved rules. Irreversible or outbound action ! readable card even when the human instructed it.
- `V28`: Learning offers, never grants. History `⊥` turns `ask` → `allow`; `⊥` denies alone; `⊥` adds to classifier input. Kept answer only by person's separate gesture on a lossless repeat. Cancelled or unanswered card ≠ refusal.
- `V29`: Narrowing preserves classifier ceiling. `∀` change that uncovers a previously covered command ! pre-change whole-request classifier verdict kept as ceiling; new text sent to external classifier listed.
- `V30`: Record is sufficient. `I.record` fields let every `§V` above and the plan's success measures be checked from logs alone.
- `V31`: Attested admission. `∀` tool not built-in ! admitted only when every pi-assigned `sourceInfo` fact matches `I.admit` attested entry (`source` pattern, `scope`, `origin`, `path`); role from table; gated role ! same decide / gate / box / record path as built-in of that name, `⊥` check skipped; unlisted name or any mismatch → refused (`V23` unchanged).
- `V32`: Wall told truly. `∀` boxed run the kernel refused (write, connect, setuid exec) ! reported as wall naming what was refused, exit code aside; output line naming no path ⊥ read as path; on macOS sandbox log replaces it (connect → network wall, write → text wall); log-only target ⊥ grant target (`V24` evidence rule unchanged).
- `V33`: Same wall not twice. `∀` request sharing a unit (programs, args, `cwd`, redirects, literal heredoc) with a walled request whose walls are not all hidden reads and not grantable by wall card, or running a program the kernel refused a connect / write outside roots / setuid exec (`⊥` shells, interpreters), or a program that cannot work in box (`ps`, `pgrep`, `herdr`) ! card, ⊥ box; broader match ⊥ carries wall-card grants; exact repeat keeps wall card.

## §T

Order (record → model+proofs → tighten → shadow → remove questions → full gate): T8, T9, T10, T11, T12, T19, T20, T13, T14, T15, T16, T17, T18

| id | status | task | cites |
|---|---|---|---|
| T8 | x | Extend `pi-guard/src/log.ts` + call sites in `extensions/guard.ts` per `I.record`; no behaviour change; `bun test test/ui.test.ts test/decide-scripts.test.ts test/extension.test.ts` | V22,V30,I.record |
| T9 | x | Introduce `Request` / `Owed` (`I.request`, `I.owed`) with behaviour unchanged; log `owed` from `Owed`; state cited `V17` (baseline differential vs `e460480`), `V18`, `V19` in `test/props.test.ts`, `test/z3.test.ts`, `proofs/Decide.dfy`; `V20`..`V29` land with the task citing each (owner 2026-12-15); `V26` with `T10`; exact grant beside `Rule` (decided 2026-12-15) | V17,V18,V19,I.request,I.owed |
| T10 | x | Make lifecycle effects route-independent (`I.route`), then narrow exact matching (`I.grant`), keeping pre-change classifier verdict as ceiling; regression test `npm publish --dry-run` rule vs `npm publish` | V20,V26,V29,I.route,I.grant |
| T11 | x | Tool admission (`I.admit`): refuse `job_run`, unknown tools, unsupervised bash background forms; replace trailing-`wait` proof; document interim limit in `README.md` | V23,I.admit,I.lifetime |
| T12 | x | Deferred checkpoint failure → abort + fresh gate; staged saves committed after verified start; tests: timeout, cancellation, no UI, no double run, intervening secret read | V21,V22,I.grant |
| T13 | ~ | Shadow the full proposed pipeline (`I.shadow`) on live sessions for one week; bug = unexplained difference or more effective authority; set `I.budget` numbers from data | V17,V27,V30,I.shadow,I.budget |
| T14 | . | `refuse-undecidable` outcome (`I.budget`): over budget, unparsed, opaque remote, unbounded unreadable code; semantics-preserving hints only | V18,V27,I.budget |
| T15 | . | One unit per card; classifier on uncovered units under whole-request ceiling; agent-written uncontainable file → contain or refuse (`I.card`) | V19,V25,V27,I.card |
| T16 | . | Repeat offer + refusal escalation (`I.learn`) | V20,V28,I.learn |
| T17 | . | Optional, decide on `T8` data: widen box cases (nested repos, slow first checkpoint, harmless system reads); each case shows enforced, undoable containment and its read boundary; interactive only | V17,V24 |
| T18 | . | Update `pi-guard/README.md`; run full verification (`bunx tsc --noEmit && bun test test`) + Dafny lemmas; confirm every `§V` end-to-end, no regression vs `SPEC.md` `V1`..`V16` | V17,V30 |
| T19 | x | Attested-package admission (`B24`): `pi-guard/src/admit.ts` table + match all four pi-assigned facts; `extensions/guard.ts` passes full `sourceInfo` + agent dir; tests `test/admit.test.ts`: real Mac / oma `sourceInfo` admitted in role; other path, `scope: "project"`, other source, `origin: "top-level"` refused; `run_application`, `process_list`, `apply_patch` refused; gated replacement goes through gate like built-in (`test/extension.test.ts`) | V23,V31,I.admit |
| T20 | ~ | Box walls + routing from live feedback (`B25`..`B27`): unknown EPERM → sandbox log (`src/box/seatbelt.ts`, `walls.ts` `logWalls`, `run.ts`), setuid exec wall, bwrap text wall (`44272e9`); related-call card `src/box/related.ts`, `BoxState.related` (`4780b42`); `hostOnly` + herdr kinds `src/effects.ts` `herdrKind` (`7748b7c`); tests `test/box-walls.test.ts`, `test/box-seatbelt.test.ts`, `test/box-related.test.ts`, `test/readonly.test.ts`, full `BASE_ALL=1` baseline. Open: `test/props.test.ts`, `test/z3.test.ts`, `proofs/Decide.dfy` for `V32`, `V33` (`§C`); install Mac + oma | V17,V24,V32,V33 |

## §B

| id | date | cause | fix |
|---|---|---|---|
| B20 | 2026-12-15 | `matches()` in `src/rules.ts:146-149` treats an exact rule's saved flags as optional, so a rule saved from `npm publish --dry-run` also allows `npm publish` | Fixed `T10` (`bc94281`, `6f13c30`): `pi-guard/src/grants.ts` `ExactGrant` beside `Rule` + `allowCovers` at every allow-coverage site; regression `test/grants.test.ts`; `V20` |
| B21 | 2026-12-15 | Boxed call behind an in-flight boxed run has its checkpoint deferred (`src/box/run.ts:233-268`); on failure it exits 125 after being logged `outcome: allow` (seen 4× in session `01a27802`, nested repo `.claude/worktrees/agent-a24e3e55b7dbd8338`) | Fixed `T12` (`747c63e`): wrapper stopped before command (release failed, gave up waiting, stopped while waiting: `waits && !released`) → `not-run`; `finishBox` records `⊥` wall, so retry gated afresh (before: wall record → retry carded); kept answers written only when call ran (`pi-guard/src/keep.ts`); regression `test/box-extension.test.ts`, `test/keep.test.ts`; `V21`, `V22` |
| B22 | 2026-12-15 | `GATED_TOOLS` = `bash`, `edit`, `write` (`src/decide.ts:152`); `job_run` and other extension tools pass unchecked (15 ungated jobs in session `01a27802`) | Fixed `T11` (`2bc9a45`, `3ae914f`): `pi-guard/src/admit.ts` `admitTool` admits by name + built-in source, refuses rest incl. `job_run`; `lifetimeWhy` refuses unsupervised jobs; regression `test/admit.test.ts`; `V23` |
| B23 | 2026-12-15 | `analyse()` checked the monitor before saved deny rules (`src/decide.ts`); under taint a deny-rule call got stage `monitor`, which `extensions/guard.ts` `gate()` shows as an approvable card, so a person could allow what their deny rule forbids | Deny rules before monitor in `analyse()` (as `decidePaused` already does) + `test/deny-before-monitor.test.ts`; `V19` |
| B24 | 2026-12-16 | `admitTool` (`src/admit.ts`) admits only `builtin:<name>`; `pi-better-sandbox` registers `read`/`write`/`edit`/`bash`/`run_application`/`process_list` under same names (first registration wins, pi 1.10.0 `runner.js:418-427`) → after install of `61be076` every call refused, `⊥` card, pi unusable Mac + oma (session `01a27da5`, 07:51); baseline gated by name | Fixed `T19` (`e99f895`): `pi-guard/src/admit.ts` `ATTESTED` + `attestedOf`, all four pi-recorded facts or refuse; regression `test/admit.test.ts`, `test/props.test.ts` V31, `test/extension.test.ts`; Dafny `AttestedOnlyInRole`; installed Mac + oma; live probe 2026-12-16 `getAllTools()`: `source` `npm:pi-better-sandbox` (oma `@0.14.0`), `scope` `user`, `origin` `package` |
| B25 | 2026-12-16 | herdr CLI under box: seatbelt `(deny network-outbound (remote unix-socket))` refuses `~/.config/herdr/herdr.sock`; Rust `Os { code: 1, kind: PermissionDenied }` names no path, ⊥ `NETWORK`, and a trailing `jq` pipe made exit 0 so sandbox log never read → `walls: []`, ⊥ card, agent gave up (session `01a27e39`, 10:48) | `T20` `44272e9`: pathless EPERM → unknown wall, log read even at exit 0, network-outbound → network wall; `7748b7c`: herdr `hostOnly`, screen reads `net`, actions `remote-exec`; `V32`, `V33` |
| B26 | 2026-12-16 | Re-ask keyed on exact command text (`state.needsOutside`, `src/box/run.ts:56`): agent trimmed walled compound to `mkdir -p .scratch/t69/control/.github` → boxed again, same wall, ⊥ card (session `01a27e97`, 11:59) | `T20` `4780b42`: `src/box/related.ts` unit keys → card; `V33` |
| B27 | 2026-12-16 | tart under box: `utimensat(2) failed` read as path `<root>/utimensat(2) failed` (`pathsIn`); real target `~/.tart/vms/<vm>` only in sandbox log; `/bin/ps` setuid exec (`forbidden-exec-sugid`) read as write wall; each new tart subcommand boxed, walled, retried, carded (session `01a27ec4`, 12:44-13:40) | `T20`: syscall form ⊥ path + log write → text wall, setuid → exec wall (`44272e9`); program keys → card (`4780b42`); `ps`/`pgrep` `hostOnly` (`7748b7c`); `V32`, `V33` |
