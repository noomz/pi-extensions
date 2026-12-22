# SPEC: pi-guard decidable requests (per-unit decisions, exact grants, every door)

Approach + rationale: `docs/superpowers/plans/2026-12-15-pi-guard-per-unit-decisions.md` (approved 2026-12-15; 8 Codex reviews, last APPROVE WITH CHANGES). Format: `FORMAT.md`. Ids continue `SPEC.md` (`V16`, `T7`, `B19`) and stay unique across both files. Names marked `?` are proposed, to confirm at build.

Routing redesign (owner approved 2026-12-17): `SPEC-boundary.md`, one boundary per session, replaces the routing part of the 2026-12-15 plan. Amended here for it on 2026-12-17: markers in `§C` and `§I`; `V17`-`V21`, `V23`-`V25`, `V27`, `V31`-`V33` reworded, one clause of `V28`; `T13`, `T14`, `T18`, `T20` noted; `T15`-`T17` superseded; `B28`, `B29` added. Reworded `V` text holds from the task of `T21`..`T27` (`SPEC-boundary.md`) that cites it, staged where the text says so; until then the behaviour of `aeb7e07` stands, and a `V` whose task is not `x` is pending, not violated.

## §G

`pi-guard` prevents bad outcomes from prompt attack, model mistake, unknown bug, human mistake with human hands-off: `⊥` ask a question nobody can answer; undecidable request → refuse, not ask; `⊥` less protected than today.

## §C

- Repo package: `pi-guard/` (TypeScript ESM, Bun, `@earendil-works/pi-coding-agent`). Baseline commit `e460480`. [2026-12-17: `V17` baseline moved to `aeb7e07`.]
- Verification (run from `pi-guard/`): every task ! `bunx tsc --noEmit` exits 0 AND its targeted `bun test ...` exits 0. Final task: `bunx tsc --noEmit && bun test test`. Dafny lemmas ! verified separately (`proofs/README.md`); `bun test test` does not verify them.
- Each task that changes behaviour ! extends `test/props.test.ts`, `test/z3.test.ts`, `proofs/Decide.dfy` for its cited `§V` in the same task. [2026-12-17 exception: `T20`'s duty for `V32`, `V33` moves to `T22`, both reworded.]
- Two task kinds. Tightens (`T8`..`T12`): ship when proved. Removes questions (`T13`..`T16`): ship only after `T13` shadow shows `V17` holds. [2026-12-17: `T13` shadow models only `T14`..`T16`, which never turn a block, card or box into a run (`src/shadow.ts:157-161`) → `⊥` judge of the redesign; its gate holds for `T14` only (`T15`, `T16` superseded). Redesign tasks: `SPEC-boundary.md` `§C`.]
- Whole-request checks unchanged and first: `hard-deny`, deny rules, monitor (`B23`), ask rules, provenance, script race, `script-changed`, git-review eligibility (`src/decide.ts:310-354`, `src/git-review.ts`). [2026-12-17: each stays first, on the whole request, while it exists; where each check lives after the redesign: `SPEC-boundary.md` `§C`.]
- Decisions (owner, 2026-12-15):
  - `job_run` refused in guarded session until `pi-bg` supervises jobs.
  - Card → box replacement already in force (Jev/fallback ask, boxable → boxed, no card); widening it = optional, decided on `T8` data. [Superseded 2026-12-17: every agent command boxed (`V34`, `T22`).]
  - Learning = offer only; history `⊥` grant.
  - Host = trust (kept answer), `⊥` containment.
  - Exact grant = separate type beside `Rule` (like `ScriptEntry`); `Rule`, `matches`, `contains`, `overlaps`, `conflicts` in `pi-guard/src/rules.ts` + `proofs/*.dfy` stay closed (`SPEC.md` `V14`).
  - Exact `Rule` saved before grants (no `SavedRule.grant`) → narrowed in decide, `rules.ts` untouched: `pi-guard/src/grants.ts` `keptExactly` ! call flags = saved flags as set, `⊥` `=value`, `⊥` env assignment or earlier export (`legacyUnseen`).
  - Box home build caches (`~/.cache`, `~/Library/Caches`, ...) `⊥` writable, whichever route allowed the run (take the lower, `V26`; `src/route.ts` `BOX_CACHES`).
  - `I.lifetime` absent today (`pi-bg` records wrapper exit only) → `job_run` refused; contract needed only to admit it later (`T11`).
  - Every bash `&` refused; trailing `wait` `⊥` proof of join, exception dropped (`T11`). [Superseded 2026-12-17 at `T24`: job in the box (`I.job`); until then, on Linux until `T27`, and under `/guard off`: as written.]
  - Kept answers saved at run end (2026-12-16, `T12`): pi gives `⊥` start signal between guard answer and tool start (`tool_execution_start` fires before `tool_call` hooks) → start proved only by `tool_result`; saved iff status `ran`, in one step, all or none (`pi-guard/src/keep.ts` `commitKeeps`). Esc after start (`aborted`) → nothing saved.
  - Tool not built-in (`sourceInfo.path` ≠ `builtin:<name>`) → refused until reviewed: MCP tools, `codemode`, `tool_search`, `powershell`, `pi-bg` `job_*`, any extension tool (`pi-guard/src/admit.ts` `admitTool`). [2026-12-17: "reviewed" = `/guard admit` by the person (`T23`, `V31`); `job_run` stays refused by name.]
  - Every identifiable lifetime form refused, `/guard off` too: `&`, `nohup`, `setsid`, `disown`, coproc, `sudo -b`, process substitution, same forms in plain ssh script (`lifetimeWhy`). [Superseded 2026-12-17 at `T24` on macOS with the guard on: a lifetime form in the box = job (`V23`). Remote forms at the ssh door, Linux until `T27`, `/guard off`: as written.]
  - Service / session / scheduler verbs (2026-12-16, `serviceKind`): start or schedule → refused; stop / reload / remove → normal pipeline; unclassified verb, every `busctl` / `gdbus` / `dbus-send` → forced card (no rule, Jev, box); `/guard off` → stop + unclassified via normal pipeline. [2026-12-17: start / schedule stays refused on a host route and at a door (lifetime pi-guard cannot find, `V23`); in the box → a job when its process stays in the box, else a wall that is never granted.]
  - Tool admission also by attested package (2026-12-16, `B24`): tool whose pi-assigned `sourceInfo` (pi sets it, `⊥` agent / extension) names package in `I.admit` table, `scope: "user"`, `origin: "package"`, `path` = `<agent dir>/npm/node_modules/<pkg>/index.ts` → admitted in role table gives its name. Package already runs in pi process → admitting its reviewed tools grants `⊥` authority beyond loading it. Per-version hash rejected (upkeep, `⊥` gain in-process). [2026-12-17: table moves from source to the person's settings, changed only by `/guard admit` (`V31`, `T23`).]
  - Box walls and routing from live feedback (2026-12-16, `B25`-`B27`): `ps`, `pgrep`, `herdr` lists / status stay questions (`V17`): never boxed (`hostOnly`), card; saved rule answers it only until a boxed run in the session, then card again (follow-the-box held, `⊥` unboxed run without person). Read-only `ps` / herdr lists (no card) deferred to `T14`..`T16` batch after `T13` shadow. Sandbox reaching herdr socket rejected: server types into other panes → full escape. [Superseded 2026-12-17: process list = helper door, herdr = plain door (`T23`); `hostOnly`, `herdrKind`, follow-the-box and related-call cards removed (`T27`, `V33`). Herdr socket inside the box stays rejected.]
- Decisions (owner, 2026-12-17: session boundary, hosts in the box, closed home for reads, machines in a task, Jev, `/guard admit`) and the give-ups accepted with them: `SPEC-boundary.md` `§C`.
- Non-goals:
  - Gate approves, runs, or promises part of a request (`V18`). [Reworded 2026-12-17 from "Run part of a request": during the run a wall or a refused door call stops that operation only, give-up 2.]
  - Tell agent any part of a refused request is approved.
  - Weaken `hard-deny`, monitor, provenance.
  - No-write box (parked).
  - History as classifier input.
- Known limits (document in `pi-guard/README.md`):
  - Foreground program may leave children after tool returns (`extensions/guard.ts:775-785`, `README.md:270`); `V23` interim only until descendant supervision exists. [2026-12-17: closed on macOS at `T24` by the box-membership scan (`I.job`).]
  - Box read denial differs by backend (`src/box/seatbelt.ts:151-155,228-230`, `src/box/bwrap.ts:65-80`, `src/box/policy.ts:54-55,145-155`); non-secret-named sensitive data readable in box; rollback cannot restore `.env*`, `node_modules`, build output, files > 10 MB.
  - Refusal may be final: no semantics-preserving readable form → work done by human or not at all.
  - Pin covers entry file only (`SPEC.md` Known limits).
  - Exact `Rule` saved before grants `⊥` checks `cwd`, redirects, flag order; only a fresh exact save (`ExactGrant`) keeps them.
  - Exact save for command whose alt copies run in two `cwd`s keeps one `cwd` → identical request asks again (safe; UX follow-up).
  - `V23` refusal covers forms named from parse only: unreadable script (`bash -lc`, `zsh -c`, `eval`) containing `&` → card, not refusal.
  - Self-daemonizing foreground program (forking dev server, leftover watcher) outlives call uncaught until descendant supervision. [2026-12-17: closed on macOS at `T24` by the box-membership scan (`I.job`).]
  - `busctl` / `gdbus` / `dbus-send` card can start a unit (`StartUnit`) if person approves; card is the only guard there.
  - Kept answer covers only its own call until that call ends: later calls of same batch decided as if answer not given (new rule / pin `⊥` covers, cleared secret mark holds, allowed egress host still checked, vouched value still third-party) → identical second call gets own card (safe; `T12`). [2026-12-17: still true for an answer that approves a call; an answer that adds a thing to the box holds at once (`V21`).]
  - Card-time store / monitor rebuilt before `tool_result` (`setup()` on cwd change) → staged answers dropped with warning, `⊥` written into stale store (`T12`).
  - Folder grant that cannot be written: approved call runs once, grant `⊥` kept, warning at run end (before `T12`: call blocked at card). [2026-12-17, from `T22`: a folder answer holds at once for the session; a standing one is written by `/guard keep` (`V21`).]
  - Pre-existing: `planOffers` dedupes rules by JSON, `extensions/guard.ts` save loop pairs `rules[i]` with `plan.uncovered[i]` → for `a; a; b` rule `b` paired with `a`, S1 refuses save (fails closed).
  - Hostile update to attested package not caught (runs in pi process anyway; `V31`).
  - `pi-better-sandbox` sandbox On → pi-guard box nested in its `sandbox-exec`: untested on macOS.
  - `job_run` refused until `pi-bg` provides `I.lifetime`; `~/.pi/agent/AGENTS.md` (Mac, oma) still sends agent to `job_run` → must say foreground `bash`. [2026-12-17: at `T24` the boundary text replaces the "Background work" section.]
- Side note, unchecked (first read of `claude-skills/SPEC-handoff-receipt.md` §G-§I only, 2026-12-15): compat with `handoff-receipt`. (a) its `I.auth.decision` = `allow | ask | deny` has no value for `refuse-undecidable` or contained-no-card; (b) its grant receipt is written at the card answer, while `V21` saves grants only after verified start; (c) `I.admit` ! admit any LLM-callable tool its pi extension registers (only `/receipts` command seen); (d) unknown whether its pi adapter reads `pi-guard` log entries, whose shape `T8` changes.
- Open (resolve before the citing task starts): budget numbers (`T13` → `T14`). [`I.lifetime` resolved 2026-12-15: absent today → `job_run` refused, see Decisions] [2026-12-17: the budget also gates door calls (`T23`); redesign prototypes: `SPEC-boundary.md` `§C`.]

## §I

### `I.record` (`pi-guard/src/log.ts`)

- Per unit: `programs`, `cwd`, `host?`, `file?` (code it runs), `role` (`rule` | `readonly` | `needs`), matched rule id.
- Per card: text shown, answer, `askMs`; `cancelled` ≠ `refused` (today both logged as denial: `src/ui.ts:808-811`, `src/log.ts:60-63`).
- Per request: `owed` (`I.owed`), route, retry correlation id, saves actually written, terminal status (`ran` | `aborted` | `not-run`), why a box did not start, deferred checkpoint failure as own field.
- `outcome: "block"` when a boxed call did not run (today `allow`).
- Programs `⊥` deduplicated (today `src/log.ts:84`).
- Redesign (`T21`, `T26`): per call: walls and other refused operations (kind, target, attributed to this run or not), answer + scope, door call (program, args as run), connection (`host:port`), job start / stop, tool call, refused read, `/guard off` period. Enough for `I.report` (`V39`) and for the success measures of `SPEC-boundary.md` `§C`, incl. refusal share + answer time per card kind.

### `I.request` (`pi-guard/src/request.ts` ?)

- `Request = { text, tool, units: Unit[], cwd, lifetime: "returns" | "outlives", parsedOk }`.
- `Unit` = one pipeline (shared `pipeId`) or one simple command, with resolved `cwd`, `host?`, `file?`; all `alt` copies of a command ∈ same unit.
- Built from `ParseResult.commands` (`src/parse.ts:93-107`); `cwd` from the call's own input, `⊥` assumed `ctx.cwd` (`extensions/guard.ts:798,855,907,919,997`).

### `I.owed` (`pi-guard/src/decide.ts`, `pi-guard/src/gate.ts`, `pi-guard/extensions/guard.ts`)

- `Owed = { denied, review: "none" | "human" | "classifier" | "containment", containment, lifetimeOk }`, computed once on whole request, carried unchanged to run.
- Sources ! include history and lifecycle, not only `decide.ts`: saved ask rule, provenance, `script-changed`, git change, irreversible / leaves machine, failed endpoint verification (`src/decide.ts:435-438`), monitor decision surfaced as card (`extensions/guard.ts:1071-1078`), follow-the-box and wall history (`src/box/run.ts:48-58`), whole-request classifier verdict.
- Redesign: computed before the run from what the request shows; a crossing found during the run (wall, door call, host ∉ boundary) → owed its card at that moment (`V19`). From `T22`, before a boxed run only these ask or stop: `hard-deny`, deny rule, saved ask rule, monitor, provenance, classifier `deny`. Classifier `ask`, irreversible / leaves machine, follow-the-box and wall history ask nothing before the run (give-up 1); leaving the machine is owed at the crossing. `script-changed` asks while a host route exists; git change and failed endpoint verification ask at their doors (`T23`).

### `I.route` (`pi-guard/extensions/guard.ts`)

- Lifecycle effects keyed on request, `⊥` on verdict stage: active-script registration (`:860-870`), scratch ownership (`:872`), follow-the-box / post-box cards (`src/box/run.ts:50-57`), cache write authority (`src/box/policy.ts:134,169`; take the lower), writer tracking.

### `I.grant` (`pi-guard/src/grants.ts` ?, beside `Rule`; `pi-guard/src/offers.ts`, `pi-guard/src/store.ts`)

- Exact grant matches: ordered args, flags with values, redirects with semantics (`>` ≠ `>>`), `cwd`, `host`. Unrepresentable (dynamic, unresolved) → no save offered.
- Staged per request; committed in one step after verified start: rules, script pins, egress, wall grants, folder grants, provenance vouches. [2026-12-17, from `T22`: an answer that adds a thing to the box holds from the moment given (`V21`); only answers that approve a call stay staged.]
- Taint clear applies only to history the person reviewed.

### `I.admit` (`pi-guard/src/decide.ts` `GATED_TOOLS`, `pi-guard/extensions/guard.ts:829-833`)

- Admission by reviewed tool identity + capability. Unknown implementation → refuse. Built-in readers and bounded helpers (`read`, `grep`, `find`, `ls`) admitted. Built-in shell runner other than `bash` → gated or refused. Extension replacing a built-in by name ≠ the built-in.
- `job_run` → refuse. Bash `cmd &`, `nohup`, `setsid`, `disown` → refuse. Trailing `wait` alone `⊥` proof of join (`sleep 60 & exit 0; wait`; `src/parse.ts:1353-1358`). [2026-12-17 at `T24`: in the box these forms run as jobs (`I.job`); `job_run` stays refused.]
- Attested packages (`V31`): `pi-better-sandbox` — `source` `^npm:pi-better-sandbox(@\S+)?$`, `scope: "user"`, `origin: "package"`, `path` = `<agent dir>/npm/node_modules/pi-better-sandbox/index.ts`. `read` → admitted reader; `bash`, `edit`, `write` → gated as built-in (same decide / gate / box / record path); `run_application` (use `bash`), `process_list` (use `bash ps`), `apply_patch`, any other name → refused. Any fact mismatch (other path, `scope: "project"`, other source, `origin` ≠ `package`) → refused as unknown tool.
- Redesign (`T23`): attested table moves from source (`ATTESTED`, `src/admit.ts:46`) to the person's settings (`~/.pi/agent/pi-guard/` ?; box `⊥` write); current entry migrated so `B24` `⊥` recurs. Changed only by `/guard admit <tool>`: shows the facts pi records about the tool and where its code is; takes a role: plain (only talks to the person or keeps notes → admitted) or gated like `bash` / `edit` / `write`. Refusal names the command. `⊥` card for a tool. Admitted tools listed in the boundary view, counted in the report. `job_run` refused by name.

### `I.lifetime` (`pi-bg`, outside this repo)

- Supervised job ! provides: trusted start acknowledgement, what ran and actual `cwd`, end of job AND all descendants, recovery after restart. Absent today (`../pi-bg/src/index.ts:194-221`).

### `I.budget` (`pi-guard/src/budget.ts` ?)

- Fixed limits, same for every tool and host: total expanded commands, commands per pipeline, bytes shown incl. code the request runs. Independent of saved rules. Applies to requests that would otherwise be asked. [2026-12-17: asked requests = whole-request cards + door calls (`V27`).]
- Over budget, `parsedOk === false`, opaque remote script, or unbounded unreadable code → `refuse-undecidable`.
- Refusal message names an alternative only when semantics-preserving; `⊥` drop ssh options; `⊥` split pipeline; `⊥` script-wrapping hint (`src/suggest.ts`).

### `I.card` (`pi-guard/src/ui.ts`, `pi-guard/src/context.ts`)

- One unit per card, with place (`cwd`, `host`) and stated effect; covered units collapse to a count. [Superseded 2026-12-17 with `T15`: a wall card names one thing (`I.wall`, `SPEC-boundary.md`); whole-request cards (ask rule, monitor, provenance) unchanged.]
- Classifier action = uncovered units, covered units as context; result ≤ whole-request verdict. [Superseded 2026-12-17 with `T15`: classifier `allow` no longer routes; `deny` stays on the whole request.]
- Agent-written file not containable → `⊥` run on card approval alone (`V25`). [Plain door: give-up 7.]

### `I.learn` (`pi-guard/src/offers.ts`, `pi-guard/src/store.ts`)

- Repeat of a lossless-identical approved invocation (`I.grant` representation) → card offers exact kept answer; separate gesture from approve; states coverage; dismissed → not shown again. [Superseded 2026-12-17: card `⊥` offers a standing answer; `/guard keep` after use, offered in the report (`I.keep`).]
- Past explicit refusal of same invocation → `allow` becomes `ask`; resubmitted refused invocation asked once. [2026-12-17, wall cards: a refusal holds for the session, each thing asked once.]
- Local matching; per project, per session; nothing added to classifier input; agent not told why.

### `I.shadow` (`pi-guard/src/log.ts`, `pi-guard/bench/`)

- Logs proposed pipeline result beside actual: verdict, effective authority (read / write / reach), lifecycle effects. No action taken.
- Boundary shadow (`T21`): per call, what the redesign would do (boxed, wall kind + target, door, job, host) beside actual; no action taken. Replay of sessions `01a27e39`, `01a27e97`, `01a27ec4`, `01a27f93` rerunnable by anyone (from `.planning/research/redesign/sessions-extract.ts`).

## §V

- `V17`: Never less protected. Baseline `aeb7e07` from `T21` on (was `e460480`). `∀` request denied at baseline ! denied. `∀` request blocked at baseline for lack of UI ! blocked. `∀` request that runs ! effective authority (read / write / reach) ≤ what it had at baseline (a carded call's baseline = its authority if approved), except reach to a `host:port` or machine the person answered for (give-ups 3, 4) and a job's lifetime (give-up 5). A question or refusal of the baseline goes away only in a give-up case named in `SPEC-boundary.md` `§C`, interactive session only. Compared as effective authority, not verdict alone.
- `V18`: Whole at the gate. Denial and owed review are decided on the whole request before anything runs; gate `⊥` approves, runs, or promises a unit alone; any unit refused at the gate → request blocked, agent told which unit, nothing kept. During the run a wall or a refused door call fails that operation only; the rest stays in the box; agent told which operation (`V38`).
- `V19`: Owed first, never dropped. `I.owed` computed on the whole request before the run, from what the request shows; a crossing found during the run ! owed its card at that moment. Review owed `∀` door call (card, standing answer for that exact call, or machine answer for a call to that machine; from `T23`) and `∀` connection to a host ∉ boundary (from `T25`). Containment and coverage may remove a question; `⊥` remove denial or owed review. Whole-request classifier `deny` stands even if boxable. Whole-request `ask` `⊥` becomes `allow` by judging a part. Saved ask rule ! card even with zero uncovered units (`test/gate.test.ts:67`).
- `V20`: An answer means the thing it named. `∀` answer to a wall card (`I.wall`) names one thing: a folder or file, a `host:port`, a local port, a socket, a machine (VM / ssh host), or one exact door call (program + ordered args as run); ! matches that thing only, enforced where it happens (kernel, proxy, door), `⊥` matched on command text. Answer to a whole-request card (ask rule, monitor, provenance; any card of a host route until `T27`): saved exact grant ! matches as before: ordered args, flag values, redirects, `cwd`, `host`; e.g. rule from `npm publish --dry-run` `⊥` matches `npm publish`. Unrepresentable → nothing kept.
- `V21`: Authority provisional until run starts. `∀` answer that approves a call ! saved in one step after verified start, or not at all; refused or aborted request saves nothing; observations between answer and start preserved (`extensions/guard.ts:619-620`, `src/monitor.ts:127-135`). Answer that adds a thing to the box (folder, file, host, port, socket) or puts a machine in the task (`I.door`) holds from the moment given, for one call or the session. Standing answer written only by `/guard keep` (`I.keep`); a rule the person writes by hand in the rules manager is their own rule, not an answer.
- `V22`: No record of allowed without a run. Containment cannot be set up (incl. deferred checkpoint, `src/box/run.ts:253-268`) → abort + fresh gate; `⊥` release writable box without baseline; logged `block` / `not-run`; `⊥` double execution.
- `V23`: Every tool, every lifetime (was "Every door"; door now = `I.door`). `∀` tool call ! admitted by identity per `I.admit` or refused; `⊥` pass-through of unknown tool. Process started in the box, or by a door program itself, ! outlives its call only as a job pi-guard can find and end with everything it started (`I.job`); any other such lifetime → refused, `⊥` answer changes that. Lifetime forms read from a remote script at the ssh door → refused as at `aeb7e07`, machine in the task or not; remote script pi-guard cannot read → card, as at `aeb7e07` (`B32`, owner 2026-12-22). A process that a host service starts on a door call's request, or that an admitted tool starts, is outside pi-guard's reach (`SPEC-boundary.md` Known limits). Until `T24`, on Linux until `T27`, and under `/guard off`: every identifiable lifetime form refused, as at `aeb7e07`.
- `V24`: Contained means enforced. Containment = kernel-enforced local box with undo. Boxed run that reaches a host ∈ boundary is still boxed; the named host = trust, `⊥` containment. Folder without undo = trust, card says so. Host, VM, socket, admitted tool, human declaration, past approval `⊥` containment.
- `V25`: Reviewed code is the code that runs. Guard cannot guarantee reviewed bytes = executed bytes incl. imports → contain or refuse; `⊥` uncontained run justified by showing the file. Holds in the box and at built-in doors. Plain door: pi-guard cannot know what the program runs → the card says so; the card, or the standing answer the person gave for that exact call, is the only guard there (give-up 7).
- `V26`: Protection belongs to request, not route. `∀` lifecycle effect in `I.route` ! identical whichever stage allowed the request.
- `V27`: `⊥` unanswerable question. `∀` request needing a human ! each card readable per `I.budget`; else `refuse-undecidable`. Budget independent of saved rules. Wall card names one thing (`I.wall`). `∀` door call ! readable card, or standing answer for that exact call, or machine answer for a call to that machine. Push ! card every time, even when the human instructed it. Connection to a host ∈ boundary is covered by that host's answer. Tool `⊥` card: `/guard admit` or refused.
- `V28`: Learning offers, never grants. History `⊥` turns `ask` → `allow`; `⊥` denies alone; `⊥` adds to classifier input. Kept answer only by person's separate gesture on a thing a session already used, kept losslessly (`V20`) [2026-12-17, from `T22`: was "on a lossless repeat"; the gesture is now `/guard keep`, `I.keep`; the design note said this text stays]. Cancelled or unanswered card ≠ refusal.
- `V29`: Narrowing preserves classifier ceiling. `∀` change that uncovers a previously covered command ! pre-change whole-request classifier verdict kept as ceiling; new text sent to external classifier listed.
- `V30`: Record is sufficient. `I.record` fields let every `§V` above and the plan's success measures be checked from logs alone.
- `V31`: Attested admission. `∀` tool not built-in ! admitted only when every pi-assigned `sourceInfo` fact matches its `I.admit` entry (`source` pattern, `scope`, `origin`, `path`); entries live in the person's settings, changed only by `/guard admit` in pi's own input, `⊥` by a file write, a tool call, or a card (until `T23`: table in source; limit: a door program that types into pi's terminal, `SPEC-boundary.md` Known limits); role from the entry; gated role ! same decide / gate / box / record path as built-in of that name, `⊥` check skipped; unlisted name or any mismatch → refused (`V23`).
- `V32`: Wall told truly. `∀` boxed run the kernel refused (write, connect, setuid exec; from `T22` also other exec, Mach lookup, read) ! reported as wall naming what was refused, exit code aside; output line naming no path `⊥` read as path; output text alone `⊥` makes a wall grantable. From `T22`: grant target ! named by a kernel record that carries this run's tag (`T21`); record matched by time window alone, or wall naming nothing → told, `⊥` granted. Until `T22`: grant evidence as at `aeb7e07` (`src/box/walls.ts`). Mach service `⊥` added to the box.
- `V33`: Same wall not twice. One answer per wall, applied to `∀` later call in its scope that touches the same thing; same thing `⊥` asked twice inside the scope of its answer, except the re-asks `I.host` and `I.door` name (secret mark, third-party text) and answers that are once by design (push, door job); a refusal holds for the session. Card `⊥` moves the rest of a command out of the box: only a door program's own call crosses. Until `T27` on routes not yet boxed: related-call card and `hostOnly` as at `aeb7e07`.
- `V34`-`V39` (one box, one list for every tool, boundary visible, some things no answer opens, no dead end, report): `SPEC-boundary.md` `§V`.

## §T

Order (record → model+proofs → tighten → redesign: measure → folders → shadow → doors+tools → budget → jobs → hosts+reads → report+proof → remove → full gate; rows `T21`..`T28` in `SPEC-boundary.md`; `T13` runs meanwhile, `T23` needs its budget numbers): T8, T9, T10, T11, T12, T19, T20, T21, T22, T13, T23, T14, T24, T28, T25, T26, T27, T18

| id | status | task | cites |
|---|---|---|---|
| T8 | x | Extend `pi-guard/src/log.ts` + call sites in `extensions/guard.ts` per `I.record`; no behaviour change; `bun test test/ui.test.ts test/decide-scripts.test.ts test/extension.test.ts` | V22,V30,I.record |
| T9 | x | Introduce `Request` / `Owed` (`I.request`, `I.owed`) with behaviour unchanged; log `owed` from `Owed`; state cited `V17` (baseline differential vs `e460480`), `V18`, `V19` in `test/props.test.ts`, `test/z3.test.ts`, `proofs/Decide.dfy`; `V20`..`V29` land with the task citing each (owner 2026-12-15); `V26` with `T10`; exact grant beside `Rule` (decided 2026-12-15) | V17,V18,V19,I.request,I.owed |
| T10 | x | Make lifecycle effects route-independent (`I.route`), then narrow exact matching (`I.grant`), keeping pre-change classifier verdict as ceiling; regression test `npm publish --dry-run` rule vs `npm publish` | V20,V26,V29,I.route,I.grant |
| T11 | x | Tool admission (`I.admit`): refuse `job_run`, unknown tools, unsupervised bash background forms; replace trailing-`wait` proof; document interim limit in `README.md` | V23,I.admit,I.lifetime |
| T12 | x | Deferred checkpoint failure → abort + fresh gate; staged saves committed after verified start; tests: timeout, cancellation, no UI, no double run, intervening secret read | V21,V22,I.grant |
| T13 | ~ | Shadow the full proposed pipeline (`I.shadow`) on live sessions for one week; bug = unexplained difference or more effective authority; set `I.budget` numbers from data [2026-12-17: gate holds for `T14` only; `⊥` judge of the redesign (`§C`)] | V17,V27,V30,I.shadow,I.budget |
| T14 | . | `refuse-undecidable` outcome (`I.budget`): over budget, unparsed, opaque remote, unbounded unreadable code; semantics-preserving hints only [2026-12-17: kept; asked set = whole-request cards + door calls (`T23`); inside the box nothing is asked] | V18,V27,I.budget |
| T18 | . | Update `pi-guard/README.md`; run full verification (`bunx tsc --noEmit && bun test test`) + Dafny lemmas; confirm every `§V` end-to-end, no regression vs `SPEC.md` `V1`..`V16` [2026-12-17: runs after `T27`; covers `V34`..`V39` and the success measures of `SPEC-boundary.md`] | V17,V30 |
| T19 | x | Attested-package admission (`B24`): `pi-guard/src/admit.ts` table + match all four pi-assigned facts; `extensions/guard.ts` passes full `sourceInfo` + agent dir; tests `test/admit.test.ts`: real Mac / oma `sourceInfo` admitted in role; other path, `scope: "project"`, other source, `origin: "top-level"` refused; `run_application`, `process_list`, `apply_patch` refused; gated replacement goes through gate like built-in (`test/extension.test.ts`) | V23,V31,I.admit |
| T20 | x | Box walls + routing from live feedback (`B25`..`B27`): unknown EPERM → sandbox log (`src/box/seatbelt.ts`, `walls.ts` `logWalls`, `run.ts`), setuid exec wall, bwrap text wall (`44272e9`); related-call card `src/box/related.ts`, `BoxState.related` (`4780b42`); `hostOnly` + herdr kinds `src/effects.ts` `herdrKind` (`7748b7c`); tests `test/box-walls.test.ts`, `test/box-seatbelt.test.ts`, `test/box-related.test.ts`, `test/readonly.test.ts`, full `BASE_ALL=1` baseline. Open: `test/props.test.ts`, `test/z3.test.ts`, `proofs/Decide.dfy` for `V32`, `V33` (`§C`); install Mac + oma [2026-12-17: installed on Mac + oma (`aeb7e07`); `V32`, `V33` reworded → their props / z3 / Dafny owed by `T22`; `tsc` + the four test files pass] | V17,V24,V32,V33 |

Superseded 2026-12-17 by the redesign (rows verbatim at `aeb7e07`; ids `⊥` reused): `T15` → a wall card names one thing (`T22`, `I.wall`); `T16` → `/guard keep` + report offers (`T22`, `T26`, `I.keep`); `T17` → every call boxed (`T22`, `V34`).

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
| B28 | 2026-12-17 | `src/decide.ts:580` adds "user allowed <kind> in this project N times, denied M" (`deps.wallHistory`, wired `extensions/guard.ts:1149`, `:1187`) to the facts sent to the classifier: history as classifier input, against `V28` and the `§C` non-goal; live in `aeb7e07` | Open: `T21` removes it + regression test; `V28` |
| B29 | 2026-12-17 | `grep`, `find`, `ls` admitted as built-in readers with no path check (`src/admit.ts:16` `BUILTIN_READERS`); only `read` feeds the monitor (`extensions/guard.ts:939`) → they read any file, credentials included, unseen and unmarked; live in `aeb7e07` | Open: `T21` (hidden list + monitor for every reader), `T25` (one read list); `V35` |
