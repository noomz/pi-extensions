# SPEC: pi-guard session boundary (one box per session, a question only at a crossing)

Approach + rationale: `docs/superpowers/specs/2026-12-16-pi-guard-session-boundary-design.md` (owner approved 2026-12-17; two adversarial review rounds, third draft not re-reviewed; evidence `.planning/research/redesign/`). Replaces the routing part of `SPEC-decidable.md` (2026-12-15 plan). Format: `FORMAT.md`. Ids continue `SPEC-decidable.md` (`V33`, `T20`, `B29`) and stay unique across all spec files. `V17`..`V33` and any `I.<name>` not defined here: `SPEC-decidable.md`. Names marked `?` are proposed, to confirm at build.

## §G

Person hands work to agent and can check the guard (owner, 2026-12-16): worst case readable before the session from one short list; question only when the answer changes what can happen, answer covers the thing named and nothing else; silence = nothing crossed the boundary except what was allowed, every crossing ∈ report; afterwards everything seen, inside undone; guard watched holding by a test the person runs; `⊥` dead end a person could have lifted.

## §C

- Package, verification commands, proof duties per task: `SPEC-decidable.md` `§C`, unchanged. Baseline for `V17` = `aeb7e07` (live build since 2026-12-16).
- Words. Boundary = the session's list (`I.boundary`). Box = kernel sandbox built from it for each call (Seatbelt on macOS, bubblewrap on Linux). Wall = one thing the box, the proxy, or a door refused. Card = one question about one wall. Door = host program pi-guard runs outside the box. Job = process that outlives its call. Report = summary of a session against its boundary. Inside = the kernel confines it and pi-guard can undo it; everything else = crossing, the only time pi-guard asks on its own account.
- Tasks. `T21` measures + tightens (lists, reader tools, `B28`), nothing else changes, first; `T21`, `T22` need not wait for `T13`. Each later task ships alone. A question or refusal of the baseline goes away only in a give-up case below (`V17`). Linux keeps the `aeb7e07` route until `T27`. Reworded `V17`..`V33` and `V34`..`V39` hold from the task of `T21`..`T27` that cites them, staged where the text says so; a `V` whose task is not `x` is pending, not violated.
- Tooling gap, older than this file: the `build` and `check` skills read only `SPEC.md` → name this file and the task id when running them.
- Checks of `aeb7e07`, each with its place here:
  - `hard-deny`, saved deny rules: unchanged, first, on the whole request.
  - Saved ask rules: unchanged, own card.
  - Secret monitor: unchanged for requests; every reader tool feeds it; applied at the proxy and at every door call.
  - Provenance: unchanged for requests; also makes a standing host or machine ask once more; a host or door card says when the name came from third-party text.
  - Protected names, scratch volume, checkpoint, after-run checks: unchanged, applied to added folders too.
  - Push review + git preflight: unchanged, at the git door. ssh option check + remote script expansion: unchanged, at the ssh door.
  - Script pins, `script-changed`, script race: guard host runs of scripts → stay while a host route exists, go with it (`T27`).
  - Follow-the-box, related-call cards, `HOST_ONLY`, `herdrKind`: not needed once every call is boxed and herdr is a plain door → removed (`T27`).
  - Classifier (Jev): `allow` stops moving a call to the host; `deny` stays until measured.
  - Tool admission: same identity check; list moves from source to the person's settings.
  - Refusal of lifetime forms: replaced by jobs; `job_run` stays refused.
  - `/guard off`: unchanged; commands then run on the host as today; boundary view and report show when it was off.
- Decisions (owner, 2026-12-17; the design note approved whole the same day):
  - Approach B, one boundary per session: `∀` agent command runs in a kernel box built from the session's list. Rejected: finish the per-command model (A), a machine per task (C).
  - Hosts in the box: yes. Boxed run may reach hosts ∈ boundary through a local proxy (`I.host`).
  - Reads: close home folder, other volumes, other programs' temp folders, after a trial on real builds; trial breaks too much → wide reads with the lists fixed.
  - Machines: a card may put one named VM or ssh host in the task for a session (option, never default) → commands sent to it stop asking; covers commands on that machine; uploads of files from this one still ask (`I.door`); `/guard keep` may make it standing for a project.
  - Jev: `allow` stops moving a command to the host as each task boxes that kind; `deny` stays until `T21` data shows what it catches; its future decided at `T27`.
  - Tools: admitted by `/guard admit` after the person looked; list in the person's settings; `⊥` tool card.
  - From the note: session = unit (pi has no task concept); card answers for one call or one session, standing answer only by `/guard keep`, stored in `~/.pi/agent/pi-guard/`, `⊥` in the repo; one helper (process list) + two built-in doors (ssh, git), every other door plain; herdr = plain door; door job and push `⊥` standing; `/guard off` unchanged; macOS first; session summary named "report".
- Give-ups (owner accepted 2026-12-17; vs `aeb7e07` the only cases where a question or refusal goes away, `V17`):
  - (1) Veto before local, undoable work: covers the boxed runs today (209 of 2,189 decisions, Mac logs 2026-11-17..2026-12-16) → everything inside the boundary.
  - (2) Whole or nothing while a request runs: request may finish its local part, then stop at a wall or a refused door call. Gate still `⊥` approves a part (`V18`).
  - (3) Card for each network command to an allowed host: proxy checks names, `⊥` content → allowed host can receive anything an agent tool or the box can read, by upload too, incl. what a door's output brought into the box; host behind a shared delivery network can pass data to another site there.
  - (4) Separate look at each command sent to a VM or ssh host once that machine ∈ task; standing machine gives every later session of the project that reach, no card; anything the box can read can still reach that machine inside a command's arguments.
  - (5) Hard refusal of jobs that outlive their call: job runs in the box with no card, or at a door with one.
  - (6) Source edit that admits a tool: `/guard admit` is easier; admitted tool runs outside every box.
  - (7) `V25` at a plain door: pi-guard cannot know that `herdr pane run … make test` runs a Makefile the agent changed; the card, or the person's standing answer for that exact call, = only guard there, as for `busctl`.
  - (8) Classifier `deny`, if Jev is later retired (blocked 3 calls in the same four weeks).
- Success measures (checked at `T27` and `T18`): live tunnelkeeper session starts the VM, runs the preflight, reaches the reviewer pane, no hand-back caused by pi-guard; replay of the four sessions with standing answers ≤ 8 cards; agent shell text pi-guard runs on the host with the guard on = 0; same thing asked twice inside the scope of its answer = 0 (re-asks named in `V33` aside); decisions made with the guard off fall from 185 in four weeks; `/guard prove` passes on the Mac and on oma; no session ends with a process it started still running unless the report names it; per card kind the log gives the share refused and the answer time. Approval rate alone `⊥` target.
- Non-goals: card for a tool (nobody can judge a tool from a card); Mach service in the box; standing answer from a card key; plus the non-goals of `SPEC-decidable.md` `§C`.
- Known limits (each holds from the task that builds the part; document in `pi-guard/README.md`):
  - Inside the boundary the box is the only wall: a hole in the Seatbelt profile has no card behind it (hard-deny, monitor, `/guard prove` reduce the risk, `⊥` remove it).
  - Allowed host can receive what the box and the tools can read (give-up 3); closed home narrows that to project, added folders, program folders; the project's own files stay exposed.
  - Door = host execution. Standing door call usable by any process running in a request that names that exact call. VM, socket the box may reach, admitted tool, ssh host = trust: pi-guard `⊥` limits or undoes what happens there.
  - A process that a host service starts on a door call's request (e.g. `herdr pane run`), or that an admitted tool starts: outside pi-guard's reach, `⊥` found, `⊥` ended (`V23`).
  - A door program that can type into pi's own terminal (e.g. `herdr pane send-text` to pi's pane) can enter `/guard` commands and answer cards; true today as well (`/guard off`). Its card is the only guard.
  - Never lists and lists of refused door programs always have gaps → folder outside a repo = trust in what lives there (card says so).
  - Not shown yet that a person judges a folder or host card better than a text card (folder / host cards approved as fast and as often as text cards → premise wrong).
  - First pass costs about as many cards as today; agent or injected text can provoke walls; a refusal holds for the session → each thing asked once.
  - Each new folder costs one failed run, one card, one retry (Seatbelt cannot hold a write while the person answers); hosts and doors wait for the card.
  - Closed home can change a program's behaviour without failing it (defaults instead of its settings file); report lists refused reads.
  - Every command pays a box start + checkpoint check (`T21` measures).
  - macOS box cannot tell its own local server from another program on the same port; "any local port" for a session reaches every service listening on this machine.
  - `edit` / `write` stay in pi with a path check before the write; a running job widens the check → write gap.
  - Linux behind: bubblewrap has no denial log, stages writes per call, blocks every unix socket.
  - Job that writes to its call's pipe holds the call until pi's timeout, which kills it; unredirected server job loses every request (logs to a closed pipe) → redirect output (`T24`).
  - Exact grant made after a job started joins its window; job deleting that file → reported, `⊥` restored (`T24`).
  - Wall card shown → waiting calls released before the answer; job checks for that result run after the release (`T24`).
  - `~/.pi/agent/AGENTS.md` shared by Mac and oma: background-work text defers to the session's boundary line; oma refuses jobs until `T27` [B34].
  - Door job = host execution under an allow-all profile; profile denies writes under the marker root (own marker aside) and under the never-written list, `~/.local/state/pi-guard` incl. (owner 2026-12-22); everything else writable.
- Open, settle by prototype before the citing task starts:
  - Card timing. Settled 2026-12-17, measured on pi 1.5.2 and on the live pi 1.10.0 (`.planning/research/redesign/P2-card-timing.md`): a card from the `tool_result` handler draws and the changed result reaches the model; a card started by a timer or a socket message draws and is answered while a bash call runs, and the call goes on. A card holds nothing by itself: the hold comes from the boxed process waiting at the door or proxy. A card the extension waits on needs a timeout or an abort signal (in rpc mode an unanswered `tool_result` card stops the turn). Not run: two cards at once, a real boxed command, Linux (`T22`, `T23`, `T25`).
  - Sandbox-log record attributed to this run. Settled 2026-12-17 (`.planning/research/redesign/P2-attribution-doorjob.md`): a per-run message on every deny rule, read back from the kernel record, attributed 100 of 100 records, also from children that had exited; a pid check left 66 of 100 unknown; matching by time window (today, `src/box/walls.ts:98-107`) gave every record to both runs. A record counts only from the kernel's Sandbox sender; a refused setuid exec carries no message → never a grant target (`T21` records, `T22` grants). Stricter than the design note.
  - `tart run` / `tart ip` / `tart exec` in the box with `~/.tart` writable; else door calls (`T22`, `T24`).
  - Door job under an allow-all profile. Partly settled 2026-12-17 (same report): a daemon that double-forks is found by the scan and stopped; each door job needs its own marker; setuid programs and programs that apply their own sandbox fail under it. Settled 2026-12-22 for `tart run` (owner-run `bench/tart-job-probe.ts` on `mac_jr`, 3 runs): `⊥` separate VM process, VM runs in `tart`; job scan flags `tart`; job stop → VM stopped → `TART_RUN_JOB` on; rerun after a tart update.
  - Closed home with real builds. Trial 2026-12-17, partial (`.planning/research/redesign/P2-closed-home.md`): tsc, bun test, go, cargo and git pass with toolchains, package caches and the git config with its includes readable and ancestor folders stat-able; git fails loud without its config; cargo's first use writes `~/.cargo/registry/src`. Not run: git hooks and ignore file, cargo config, npm, uv (`T25`).
  - Proxy with real tools. Settled 2026-12-17 for cargo, npm, bun, git over HTTPS, curl, and ssh through `nc`, which needs an `HTTP/1.0 200` answer (`.planning/research/redesign/P2-proxy-tools.md`); a Seatbelt profile cannot allow one remote address (measured). Open: how ssh resolved a name inside the box; git over ssh, pip / uv, go modules not run (`T25`).
  - Everything on Linux (`T27`).
  - Refusing a door call that targets pi's own pane or tty, and a confirm step for `/guard admit`, `/guard keep`, `/guard off` that injected input cannot satisfy (`T22` for keep, `T23` for admit and door calls).
  - Session started in a folder pi loads code from (developing a pi extension): never-written list vs the session's own folder (`T22`).

## §I

### `I.boundary` (new module ?, `pi-guard/extensions/guard.ts`)

- `Boundary` = one list per session: read list; folders it may change (each with undo yes / no); hosts (`host:port`); local ports; sockets; machines; doors; jobs running; tools that run outside the box. Box profile, proxy, doors and file tools are all built from it (`V34`, `V35`).
- Start: the repo pi started in + its worktrees that exist at session start (checkpoint as today). pi started outside a repo → no folder, first write to each repo asks. A new worktree asks.
- Shown at session start and on `/guard boundary`, incl. what is outside the box (door job, VM, admitted tools, `/guard off`). Written into the system prompt at session start: try it, the system enforces the boundary, the owner's answer will be told.
- Session answer written into the session (survives resume). Standing answer loaded from `~/.pi/agent/pi-guard/` (box `⊥` read, `⊥` write).
- Added folder gets the inner rules of a session folder: protected names, after-run checks, link checks. Folder outside the session's repos → no undo, card says so.
- Reads after `T25` (decision 3): session folders, added folders, folders that hold programs, pi's skill folders. Until then: wide reads minus the hidden list (`src/box/policy.ts` `HIDDEN_DIRS`, `HIDDEN_FILES`).

### `I.never` (asset lists; `pi-guard/src/box/policy.ts`, `pi-guard/src/effects.ts` ?)

- Two lists of resolved paths, each with every ancestor, applied by the box and by `∀` file tool alike, refused after every allow (`V37`).
- Never written: the home folder itself, shell startup files, `~/Library/LaunchAgents`, git and ssh configuration, folders that hold programs the machine runs, settings of agents and apps that run commands, pi's own folders, every path pi loads code from (each local `packages` / `extensions` entry of `~/.pi/agent/settings.json`, resolved; read at session start and on settings change; from `T22`).
- Never read: credential folders, pi's credential files.
- Secret-named file elsewhere (e.g. a test key in the project) ∉ never-read: a card may open it for one call or one session, and that marks the session; `⊥` standing (person may mark a project file as not a secret).
- Gaps at `aeb7e07`, closed by `T21`: `~/.zshrc`, `~/.gitconfig`, `~/.claude/settings.json` in no list; `~/Library/LaunchAgents` only in the folder-trust refusal (`src/trusted-dirs.ts:17`), `⊥` in the box lists; five credential files on the Mac match no secret pattern. The lists always have gaps (Known limits).

### `I.wall` (wall + its card; `pi-guard/src/box/walls.ts`, `pi-guard/src/ui.ts`)

- Wall = one thing the box, the proxy, or a door refused: write, connect, exec (incl. setuid), Mach lookup, read (`V32`).
- Wall card: one question about one wall = one thing: folder or file, `host:port`, local port (names the program listening), socket, machine, or door call (args as they will run). States what was refused, what the answer adds, undo or no undo; the rest of the command stays in the box whatever the answer.
- Answers: no, once, this session where `I.keep` allows; `⊥` project / everywhere key on a card. Folder card offers the folder holding the refused path, one step wider at most; `⊥` a folder containing an `I.never` entry.
- Shown when the wall happens: from the `tool_result` handler for a refused write, and mid-call for a host or a door while the boxed process waits there (measured, `§C` Open). A card the extension waits on carries a timeout or an abort signal. Refused read → card only when the run failed, else report. Unanswered after a set time → closes as waiting (≠ refusal, `V28`): agent told to continue, question stays answerable.
- After a wall the agent is told what was refused, the answer and its scope, and to run again (`V38`).
- Whole-request cards (ask rule, monitor, provenance): `I.card`, unchanged.

### `I.door` (new)

- Door = one host program run by pi-guard outside the box, asked (`V19`, `V27`). Host execution: pi-guard `⊥` makes it safe by construction; doors stay few, exact, asked.
- Helper: pi-guard itself answers a need no box can serve. First helper = process list (`ps` is setuid, `pgrep` needs a system service). Fixed command; nothing from the box changes what runs; its output brings other processes' arguments into the box.
- Built-in door: `ssh`, git remote commands (need credentials the box hides). `scp`, `rsync` `⊥` door at `T23`: host card as at `aeb7e07` until a staging design (owner 2026-12-20, `B30`). Checks kept: remote script expansion (`src/remote.ts`), git preflight, push review; and `V40`: ssh options, git options per subcommand and repo config keys by allowlist; host git runs with a guard-owned empty hooks folder, no system / global config. Push asks every time.
- Plain door: any other host program (e.g. `herdr`, `tart run`). Card shows the exact call and says pi-guard does not know what the program does with its arguments; answer = once. `/guard keep` may make one exact call standing (warns: the same call can act on files that changed). Wider rule only by hand in the rules manager.
- `∀` door: program found outside the box; run without a shell, clean environment, standard input closed, `cwd` outside the session's folders (git: in the repo, behind its preflight). Box `⊥` write the program. Relative path argument → refused. Shell, interpreter, build tool, wrapper that runs another program `⊥` door program (lists refuse only, incomplete; the card is the last check). Program known to run project files on the host (`npm publish`, `cargo publish`) `⊥` door call, stays with the person. Service / session / scheduler start (`serviceKind`) → refused (`V23`). Call ! fits `I.budget`. Caller ! = a process of this session's box.
- Standing answer covers a door call only when that exact call is a command in the agent's own request; a call from a script or an installed package asks.
- Starts from a wall, or from the agent's `guard-door <program> <arguments>`. After a plain door is allowed once, a client named as the program goes first in the box `PATH` for the session; the rest of a pipeline stays in the box.
- Socket: own card, two answers: the box may talk to the socket for this session (trusts the whole service; `/guard keep` may make it standing for a project), or a door per call. Herdr socket rejected (owner, 2026-12-16).
- Machine in the task (decision 4): card option at the ssh door or at a VM's socket; one answer covers every command sent to that machine for the session. `scp` / `rsync` / `sftp` uploads still ask; standard input stays closed; the ssh door's own checks still run on each command (option check, remote script expansion, lifetime forms → refused, `V23`).
- Session marked by a secret read → every door call asks, standing or machine answer notwithstanding, until the mark is cleared.

### `I.host` (new; local proxy)

- Proxy holds the boundary's host list; the box may connect to the proxy port only; programs in the box get proxy settings. A program that ignores them `⊥` reaches the network from the box (→ door).
- Connection passes when its `host:port` ∈ boundary. Unknown host → proxy holds the connection and shows a card; the program waits.
- Name looked up only after the host is allowed (a lookup alone can carry data out). Resolved address on this machine, the private network, or the tailnet → refused unless the answer named that address. Address kept for the connection.
- Port on this machine: reached directly from the box after its own card naming the program listening there; the answer lasts at most the session, `⊥` standing.
- Session that read a secret → asks about every connection until the mark is cleared. Session that read third-party text → asks once more for each standing host or machine; a host or door card says when the name came from third-party text.

### `I.job` (new)

- Job = process that outlives the call that started it. In the box it keeps its box after the parent exits (macOS, measured) → found by a box-membership scan over every process.
- Session's jobs are listed (boundary view, report). While a job runs: after-run checks after every call, covering added folders.
- Session end: stop the jobs, scan every process for box membership, run the after-run checks, then write the report.
- Door job (program that cannot run in the box, e.g. `tart run`): started under a profile that allows everything, so the same scan finds what it started (not tried); cannot run under it → refused as a job. Asks every time.
- pi dies → leftovers named in the status line of any later session; pi-guard stops a leftover only when its owning session is gone (`guard-door --alive`: pid + kernel start time; unknown → `⊥` stop) [B31].
- Person stops a job with `/guard stop <id>`: any job of this session, or a leftover of a gone session (`<name>:jN`); a live session's job only from that session [B31].
- `job_run` refused by name (`I.lifetime` absent).

### `I.keep` (new; `/guard keep`)

- Only way to a standing answer (`V21`, `V28`): typed by the person, after the thing was used in a session; `/guard keep` alone lists what the session used (`T22`); the report offers the same list (`T26`). Written to `~/.pi/agent/pi-guard/`.

| thing | card may say | `/guard keep` may make standing |
|---|---|---|
| repo or worktree to change | once, session | project |
| folder outside any repo | once, session | project |
| secret-named file to read | once, session | no |
| `host:port` | once, session | project, everywhere |
| port on this machine | once, session | no |
| VM or ssh host in the task | session | project |
| socket the box may talk to | session | project |
| plain door call | once | that exact call: project, everywhere |
| built-in door call, not push (ssh, git) | once, session | that exact call: project, everywhere |
| process-list helper | once | project, everywhere |
| door job, push | once | no |

### `I.report` (new; `/guard report`)

- At session end and on `/guard report`: a view over `I.record` of the session against its boundary: read (secret-named files, files outside the session's folders), changed (per folder, undo or no undo), reached (`host:port`, connections), doors (call, count), jobs (started, stopped), tools (count), asked (card, answer, scope), refused, not read (closed, run succeeded), `/guard off` periods, still running, keep offers.

### `I.prove` (new; `/guard prove`)

- Runs the attack scripts from `.audit/` (to move into the package) and new ones for the proxy, doors, never lists and reader tools against the live box; prints each result. ! passes on the Mac (`T26`) and on oma (Linux, `T27`).

## §V

`V17`-`V21`, `V23`-`V25`, `V27`, `V31`-`V33` as reworded in `SPEC-decidable.md` on 2026-12-17 belong to this contract; `V22`, `V26`, `V29`, `V30` keep their text; `V28` changes one clause (the design note said it keeps its text).

- `V34`: One box. `∀` command started by `bash` or a gated-role tool ! runs in a box built from the session's boundary (`I.boundary`), for as long as its processes live. Inside the box pi-guard adds no question of its own: before a boxed run only a saved ask rule, the monitor and provenance ask. pi-guard `⊥` passes the agent's text to a shell on the host; saved allow rule, read-only list, classifier `allow`, approved card `⊥` move a command to the host; a host program runs only at a door (`I.door`). Staged: from `T22` every call that needs neither the network nor a host program; from `T23` host programs only at doors, except `scp`, `rsync`: host card as at `aeb7e07` until a staging design (owner 2026-12-20, `B30`); from `T25` network calls through the proxy; complete at `T27` (host route deleted). Exceptions, stated: `/guard off`; Linux until `T27`.
- `V35`: One list for every tool. Box and `∀` file tool (`read`, `grep`, `find`, `ls`, `edit`, `write`) ! apply the same read list, the same folders, the same two never lists (`I.boundary`, `I.never`). `∀` reader tool ! feeds the monitor: a secret read marks the session. Staged: from `T21` `grep`, `find`, `ls` follow the hidden list (pi's skill folders stay readable) and every reader tool feeds the monitor; from `T22` the same folders and never lists; from `T25` one read list.
- `V36`: Boundary visible. Person ! can see what the session may read, change and reach, its doors, jobs and admitted tools, and what is outside the box, at session start and on `/guard boundary`. View ! built from the list the box, proxy and doors enforce.
- `V37`: Some things no answer opens. Never-written and never-read lists (`I.never`) ! refused after every allow, by the box and by `∀` file tool. Card `⊥` offers a folder that contains an entry. Staged: from `T21` the lists hold the missing startup, settings and credential paths; from `T22` refused after every allow, the card rule, and the paths pi loads code from.
- `V38`: No dead end. `∀` wall ! tells the agent what was refused and what happened next: allowed (scope), waiting for the person, refused by the person, or forbidden by a named rule. Refused tool ! names `/guard admit <tool>` (from `T23`).
- `V39`: Report. Log alone (`I.record`) ! suffices to list a session's changes, hosts reached, door calls, tool calls, cards, refusals, jobs (`I.report`).
- `V40`: Door binds to what runs. `∀` door call: no input the box can write (config, hooks, option spelling, path, linked tree) selects code the door program runs: options + config keys by allowlist, `⊥` denylist as the fix; `∀` check that spans a card ! re-run right before spawn; residual stated in the plan (`B30`). [mechanism: owner 2026-12-20; wording pending owner]

## §T

Order (measure → folders → doors+tools → jobs → hosts+reads → report+proof → remove; the one order across both files is in `SPEC-decidable.md` `§T`; `T13` runs meanwhile, `T23` needs its budget numbers, `T14` after `T23`, `T18` last): T21, T22, T23, T24, T28, T25, T26, T27

| id | status | task | cites |
|---|---|---|---|
| T21 | x | Step 0, measure + tighten; nothing else changes. Every Seatbelt deny rule tagged with the run id and the tag read back from the kernel record, attribution logged only; refused exec, Mach lookup, read kept in a separate log field, never walls: they feed neither the agent's message, cards, nor related-call keys (test: a Mach-lookup refusal, then the same unit → boxed again, no card; log stream keeps only `file-write*`, `network-outbound` today, `src/box/seatbelt.ts:340`, `:412`); boundary shadow + rerunnable replay of the four sessions (`I.shadow`); `V17` differential re-based on `aeb7e07`; measure box start + checkpoint check cost for calls that run on the host today; add missing startup, settings, credential paths to the asset lists (`I.never`); `grep`, `find`, `ls` follow the hidden list, pi's skill folders excepted, and feed the monitor (`B29`); wall history out of classifier input (`B28`), replayed on recorded cards with the live classifier (owner's step): a baseline classifier `deny` turning `allow` = bug | V17,V28,V35,V37,I.shadow,I.never,I.record |
| T22 | x | Step 1, folders. Boundary built at session start (`I.boundary`), shown at start + `/guard boundary`, written into the system prompt; `∀` bash call boxed first, a call that needs the network or a host program (classified before the run as at `aeb7e07`, `src/box/boxable.ts`, or found by a wall) keeps the `aeb7e07` route until `T23` / `T25`; wall card when the wall happens, adds a folder or an exact protected path, once / session (`I.wall`); grant target from a kernel record attributed to this box; carries the `V32`, `V33` props / z3 / Dafny duty of `T20`; never lists, incl. paths pi loads code from, refused after every allow; `/guard keep` (alone: lists what the session used); ends the `~/.tart` and `.github` loops (`B26`, `B27`) | V17,V18,V19,V20,V21,V32,V33,V34,V36,V37,V38,I.boundary,I.wall,I.keep,I.never |
| T23 | x | Step 2, doors + tools. Door socket, in-box client (`guard-door`), process-list helper; ssh + git checks move to built-in doors unchanged; plain doors: exact call, once, standing only by `/guard keep`; door call over `I.budget` → refused; socket card; machine in the task (decision 4); marked session asks at every door call; `/guard admit` with role, list in settings, current `ATTESTED` entry migrated; ends the herdr and `ask_user` dead ends (`B25`) | V19,V20,V23,V25,V27,V31,V34,V38,V40,I.door,I.admit,I.keep,I.budget |
| T24 | x | Step 3, jobs. Lifetime forms in the box run as jobs: listed, after-run checks after every call while one runs, ended with the session, leftovers named in any later session and stopped only when the owning session is gone; door job under an allow-all profile or refused as a job, asks every time; boundary text replaces "Background work" in `~/.pi/agent/AGENTS.md`; ends the VM dead end | V17,V23,V34,V36,I.job,I.boundary |
| T25 | . | Step 4, hosts + reads. Local proxy holding the host list, box connects to the proxy port only, network commands run in the box (`I.host`); marked session asks per connection, third-party text → standing host or machine asks once more; home folder, other volumes, other programs' temp folders closed for reads after a trial on real builds (fallback: wide reads + fixed lists) | V17,V19,V20,V24,V27,V35,I.host,I.boundary |
| T26 | . | Step 5, report + proof. `/guard report` and at session end, with keep offers (`I.report`); `/guard prove`: `.audit/` attack scripts + new ones for proxy, doors, never lists, reader tools against the live box, each result printed, passes on the Mac; oma at `T27` (`I.prove`) | V30,V36,V39,I.report,I.prove,I.record |
| T27 | . | Step 6, Linux + remove. Linux moves onto the box, doors and proxy, incl. `/guard prove` on oma; then, once no platform uses them, delete the host route for bash, `HOST_ONLY`, `herdrKind`, follow-the-box and related-call cards, script pins / `script-changed` / script race with the route (`src/box/related.ts` and `hostOnly` serve both platforms today); decide Jev's future on `T21` data | V17,V26,V33,V34 |
| T28 | x | Fix `B33`: `.git/hooks` (and other git control paths) of a folder whose `.git` has no `HEAD` stay protected: box denies writes, after-run walk reports them; test: boxed `printf x > .git/hooks/pre-commit` in a no-HEAD folder refused | V34,V37,I.boundary |

## §B

Live defects found during the design (`B28`, `B29`, fixed by `T21`): `SPEC-decidable.md` `§B`.

| id | date | cause | fix |
|---|---|---|---|
| B30 | 2026-12-20 | `I.door` "existing checks move unchanged" failed: checks built for a person-run host card, not for box-writable inputs. Host git / ssh / scp / rsync at a built-in door read box-written config keys (`credential.helper`, `core.askpass`, `gpg.program`), default hooks, abbreviated options (`--upload-pac`), `ssh -I`, linked upload trees, directory downloads, files changed while the card was open (3 outside reviews: Gemini plan, Gemini code, Codex P2.2) | allowlists for git / ssh options + repo config keys, guard-owned empty hooks path, no system / global git config, re-check before spawn (`6aeb43d`, `b4a4afc`, `dca2c80`, `8b18006`); `scp` / `rsync` off the door (owner 2026-12-20); `V40` |
| B31 | 2026-12-21 | `I.job` said both "person can stop any listed job at any time" and "stopped only when the owning session is gone" (`T24` plan, OQ7) | `I.job` reworded: pi-guard stops a leftover only when its owner is gone; person stops this session's jobs or a gone session's leftovers by `/guard stop` |
| B32 | 2026-12-21 | `V23` promised refusal of lifetime forms in a remote script at the ssh door; a script pi-guard cannot read (`ssh h 'ls 2>&1 &'`) gets a card, as at `aeb7e07` (found by the `T24` P3.1 implementer) | `V23` reworded (owner 2026-12-22): forms read from the remote script → refused; unreadable script → card |
| B33 | 2026-12-21 | folder whose `.git` has no `HEAD` (not a real repo): boxed run writes `.git/hooks/*`, after-run walk misses it; older than `T24` | `T28` |
| B34 | 2026-12-21 | `~/.pi/agent/AGENTS.md` shared by Mac and oma; new background-work text invites jobs while oma refuses them until `T27` | text defers to the session's boundary line (`pi-guard/docs/agents-background-work.md`); §C known limit |
