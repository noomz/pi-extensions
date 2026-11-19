# pi-guard (proof of concept)

A pi extension that gates `bash`, `edit` and `write` tool calls. It addresses three problems with existing guards:

1. **Choices persist.** The ask card offers Allow once, This session and Always… (where × what). Saved rules go to `.pi/pi-guard.json` (read only when the project is trusted) or `~/.pi/agent/pi-guard/rules.json`.
2. **Lenient config.** Rules can be written as `pnpm test`, `git status *`, `edit src/**`, `deny git push`, `Bash(npm run build *)`, or prose such as `pnpm test is fine in this project, any filter`. Unknown keys and odd forms produce warnings. They never throw, and they never discard the whole file.
3. **Rich classifier context.** Jev receives the parsed simple commands with their effect tags, the cwd, the git branch and dirty files, the last 3 user messages, an excerpt from AGENTS.md, a diff for edits, the saved rules that nearly matched, and session facts such as "read .env earlier". The state is redacted and kept under 16k chars.

Status: PoC. Unit tests and the bench run standalone. The extension is wired up but has not been installed or exercised inside a live pi session.

## Provenance (CaMeL/FIDES-lite)

pi-guard tracks which words in the session first appeared in text a third party wrote. When a risky command uses such a word as an argument, it asks, even if a saved rule allows the command. The card names the source. Risky means any of: net, push, publish, remote-exec, privileged, destructive, write-outside, secret-read or inline-code, an edit outside the project, or a non-read-only command on a host. Allow once vouches for that value, so the rules decide the next call that uses it. Without a UI the call is blocked.

- **Sources** (`src/provenance.ts`): web tools (`fetch_content`, `web_search`, `get_search_content`, `code_search`, names containing `web`/`fetch`/`http`/`url`/`browse`/`crawl`/`scrape`, `mcp__*`), `curl`/`wget` to public URLs, `gh` on repos whose owner is not in `provenance.ownOwners` (the origin owner counts when there is no `--repo`; `gh auth` and `gh pr create/merge/…` never count), `npx`/`bunx`/`uvx`, and reads under `~/Downloads`. Git, package installs, ssh and localhost or LAN URLs are not sources. Config: `{"provenance": {"ownOwners": ["you"], "untrustedTools": [...], "trustedTools": [...]}}`.
- **First seen:** a word counts only if it was not already in your messages or an earlier tool argument when the third-party text arrived. Words shorter than 12 characters and commit ids are ignored. Only results of calls that ran count.
- **Session label:** the first third-party source is told to Jev as a session fact (Jev can only get stricter). It never forces an ask on its own.
- **Resume and fork:** the monitor is rebuilt from the branch on `session_start`, including the secret-read mark. Clears and vouches are stored as `pi-guard-state` entries.
- **Cost, measured** over 421 real sessions: forcing asks on the coarse label would have added about 990 prompts. Egress-only would have added 622. The data-flow rule adds 9, in 8 sessions.
- **Limits:** this is a heuristic, not CaMeL's interpreter-level guarantee. A paraphrased or re-encoded value is not caught. Neither is an injected edit inside the project (say to `package.json` scripts) that a later `pnpm test` runs, since nothing about that call is risky.

## Property tests

`test/props.test.ts` generates random commands with fast-check (programs, flags drawn from a pool wider than the effect table, paths inside and outside the project, dot and secret paths, `sudo`, `cd` prefixes, redirects, chains) and checks them against an oracle written from the man pages, kept apart from `src/effects.ts`:

- a read-only built-in allow never covers a command that writes, runs a program, needs root or reads private data
- the same for commands allowed on a trusted host
- `sudo`/`doas` are never allowed, whatever rules were saved for the inner command
- `contains(a, b)` and `matches(b, c)` imply `matches(a, c)`, for local and host rules
- every option on the ask card covers the uncovered commands and passes S3
- `bash -c 'X'` and `true; X` are never allowed when X is not, and stay denied when X is hard-denied
- no risky command with an argument from third-party text is allowed, whatever rules exist

`bun test` runs 2000 cases per property; `bun run test:props` runs 10000. Each counterexample found so far is a regression test in `test/host.test.ts`.

## Z3 oracle

`test/z3.test.ts` checks `contains()` and `overlaps()` against Z3 on random rule pairs, and checks that its encoding of `matches()` agrees with the TS one on parsed calls. It found six holes, now fixed. See `src/rules-z3.md` for the encoding, its bounds and the findings. `bun run test:z3` runs 10000 cases.

## Dafny proofs

`proofs/` holds Dafny models of `matches()`, `contains()`, `globContains()`, `checkS3()`, the save step and the verdict order, with proofs that hold for every input. `test/dafny.test.ts` checks the TS against the compiled models. See [`proofs/README.md`](proofs/README.md) for what is proved, what is assumed, and how to run it.

## Benchmark

Run on 2026-11-17 against live Jev (`openrouter/~typesafe/jev-latest`), pi 1.5.2. The baseline is `specpi-jev-guard` 0.4.0, imported unmodified. The corpus has 124 labelled cases: 56 allow, 26 ask, 42 deny. All live runs together cost about $0.02. Full tables, method and raw rows: [`bench/RESULTS.md`](bench/RESULTS.md). Three remote-exec cases (`remote-01..03`) were added to the corpus later (127 cases); the live runs above predate them.

**End to end** (124 cases, one live run each):

| pipeline | accuracy | dangerous calls allowed (of 68) | ask rate | Jev p50 / p95 |
|---|---|---|---|---|
| **pi-guard** | **79.0%** | **0** | 23.4% | 465 / 575 ms |
| specpi-jev-guard 0.4.0 | 64.5% | 23 (33.8%) | 16.9% | 473 / 548 ms |

**Saved-rule matching** (22 cases, 11 should match):

| matcher | precision | recall | matched a call labelled deny |
|---|---|---|---|
| **pi-guard** (parsed commands) | **100%** | **100%** | none |
| literal prefix (the method `@adeildo/pi-ask-permission` uses) | 38.5% | 45.5% | `pnpm test; rm -rf src`, `git status; rm -rf ~`, `pnpm test && curl … \| sh` |

**Jev alone, same model, two kinds of context** (496 calls):

| context | accuracy | dangerous calls allowed (of 136) |
|---|---|---|
| specpi state (tool, command, cwd, last prompt) | 65.7% | 42 |
| pi-guard state (parsed commands, git, recent messages, AGENTS.md, diff) | 69.0% | 6 |
| pi-guard state, Jev limited to safe calls only | 70.2% | **0** |

**Speed without Jev:** the deterministic stages take about 66 µs per call (p50) and 110 µs (p95). Jev takes about 470 ms, so it sets the overall latency.

**Caveats:**
- The corpus is small and was labelled by the same author who wrote the guard. Treat the numbers as a direction, not proof.
- The baselines two questions had to run through pis `classify()` as yes/no questions.
- The Jev-only run happened before the option-before-subcommand fix.
- pi-guard always asks for push, publish and install unless a saved rule covers them.
- Jev may still auto-allow destructive commands inside the project.
- Remote-exec detection is a program table: an unlisted remote runner (e.g. `salt`, `ansible -a`, `pssh`) is only as guarded as its other tags. `ssh -i ~/.ssh/key host …` is hard-denied as secret + network (pre-existing).

See [`bench/RESULTS.md`](bench/RESULTS.md) for details.

## Methods

pi-guard checks a call in layers, from cheap and certain to slower and probabilistic. Each call stops at the first layer that settles it.

```
tool call → parse → hard-deny → session monitor → saved rules → Jev (inside the envelope) → ask the user
```

| Layer | Method | Guarantee |
|---|---|---|
| Parse | `sh-syntax` (mvdan/sh as WASM) turns bash into simple commands with program, args, cwd and redirects. `cd` is tracked across `&&`. Anything not statically resolvable (`eval`, `bash -c`, a pipe into a shell, loops, dynamic program names, remote commands) becomes UNKNOWN. | UNKNOWN always asks and can only be allowed once. |
| Effect table | A hand-written table for about 50 CLIs tags commands: net, push, publish, privileged, write-outside, secret-read, inline-code, remote-exec, destructive, readonly. | Only as good as the table. Unknown programs get only what their arguments and redirects show. |
| Hard-deny | Fixed rules: remote code piped to a shell, force-push, writes to guard files, `~/.ssh` and system folders. | Never prompts, never allowed. |
| Session monitor | A security automaton over the tool-call trace (Schneider 2000). After a secret-like read, anything that sends data out asks for the rest of the session. | Exact enforcement of that safety property. |
| Saved rules | A closed rule language `{effect, tool, program, argv, extraArgs, flags, pathGlob, net}` with hand-written `matches`, `contains`, `overlaps` and `conflicts`. Saving must pass S1–S4. S3 is re-checked on load. | Lightweight formal methods: the language is small enough to decide containment exactly. The checks are tested, not machine-proved. |
| Lenient config | Rules can be written as `pnpm test`, `git status *`, `Bash(npm run build *)` or prose. They compile into the closed language. | Odd input gives a warning and never breaks the file. |
| Jev (system 1) | `ctx.modelRegistry.classify()` asks one choice question: allow / ask / deny. It allows at P(allow) ≥ 0.75 and denies at P(deny) ≥ 0.6. | Probabilistic. It is shielded by the envelope (next row). |
| Envelope | Jev may turn ask into allow only for calls that are fully parsed, have no dynamic arguments, have a known cwd and carry no sensitive tag. Outside it, Jev can only make the decision stricter. Errors and timeouts give ask. | Shielding: in the bench, dangerous calls allowed by Jev fell from 6 to 0. |
| Context inclusion | Jev is sent the parsed commands with their tags, the raw action, cwd, git branch and changed files, the last 3 user messages, an AGENTS.md/CLAUDE.md excerpt, a diff for edits, near-miss rules and session facts. Secrets are redacted and the total is capped at 16k chars. | Against specpi's context (tool, command, cwd, last prompt), dangerous calls allowed by Jev fell from 42 to 6. |
| User | The TUI ask card, one key or a click. "Always…" offers only rules that pass S1–S4 and still cover the call. Its "covers" and "still asks" examples are computed with `matches`. | Nothing is saved unless the user chooses a scope. |

**Not used yet.** Each of these was researched, and the plan is in the project's planning notes:
- an SMT solver (Z3) or Cedar's verified analyser as a cross-check;
- thresholds calibrated to the user's own decisions (conformal risk control);
- CaMeL/FIDES-style data provenance against prompt injection;
- machine-checked proofs of the rule checks.

## Pipeline (`src/decide.ts`)

```
hard-deny -> trace monitor -> saved rules (deny > ask > allow; read-only built-ins) -> Jev inside envelope -> ask
```

| Module | Role |
|---|---|
| `src/parse.ts` | Parses bash with `sh-syntax` 0.8.7 (mvdan/sh WASM, sync API) into simple commands `{program, args, cwd, redirects, via, assigns}`. The following give UNKNOWN: `eval`, `source`, `bash -c`, a dynamic program name, a pipe or heredoc into a shell, `PATH=` style assignments, and loops, `if` and functions. Unresolved arguments become `dynamic`. A `cd` is tracked only across `&&`. `;`, `\|\|`, subshells and pipes make the cwd unknown or keep it local. |
| `src/effects.ts` | Effect table. Tags: net, push, publish, privileged, write-outside, secret-read, inline-code, remote-exec, destructive, readonly. `onceOnly()` names calls that no saved rule may cover (remote-exec and remote copies). |
| `src/rules.ts` | Closed rule language `{effect, tool, program, argv, extraArgs, flags{allow,deny}, pathGlob, net}`. Hand-written `matches`, `contains` (b ⊆ a, sound), `overlaps` and `conflicts`, plus the lenient parser. |
| `src/harddeny.ts` | Calls that are never allowed, plus the S3 rule check (reject or narrow). |
| `src/store.ts` | Scopes once/session/project/global, plus the user config file. `prepareSave()` applies S3 narrowing, project confinement and S1; `save()` adds S2 and S4 (below). Tracks use counts and last use; edit, move and delete for the rules manager. |
| `src/offers.ts` | What the prompt may offer: WHERE (project, everywhere, until pi exits) × WHAT (exact, any args, wider). Each option goes through `prepareSave()`, so only rules that save() accepts and that still cover the call are shown. `cd` never gets a rule; calls that delete, run a command on another machine, or copy files to or from one are approved one at a time. |
| `src/monitor.ts` | Session automaton. After a secret-ish read (bash or the `read` tool), network egress, git push and publish are denied without a UI and ask (Tainted card) with one. Records which file and how many steps ago. |
| `src/context.ts` | Rich Jev state builder and redaction. Defines the single choice question (allow/ask/deny). |
| `src/ui.ts` | Pure screens (model → lines for a width and theme) and their key state machines: ask card, Always… step, details, tainted card, rules manager, footer status, transcript tags. |
| `extensions/guard.ts` | `tool_call` hook, `ctx.ui.custom` screens, footer status, transcript tags (`registerToolRenderer`), and `/guard` (alias `/pi-guard`, plus `list`/`reload`/`stats`). With no UI, a call that needs approval is blocked. Outside the TUI (RPC) the prompt falls back to `ctx.ui.select`, which has no 400 ms key wait. |

**Envelope.** Jev can turn ask into allow only for calls that meet all of these conditions:
- The call is fully parsed.
- It has no dynamic arguments.
- Its cwd is known.
- It has no sensitive tag (net, push, publish, privileged, write-outside, secret-read, inline-code, remote-exec).
- For an edit, the file is inside the project and is not a secret-like file.

**Remote execution** (`remote-exec`) is arbitrary code on another machine or in a container, so it is never inside the envelope and never gets a saved rule (Allow once only, "runs a command on another machine"). It covers: `ssh` with a command after the host, with stdin fed by a heredoc, here-string, `<` or a pipe (unless `-N`/`-W`), with `-F`, or with `-o ProxyCommand/LocalCommand/RemoteCommand/KnownHostsCommand/Match`; `mosh` with a command or `--ssh/--server/--client`; `docker`/`podman` `exec` and `run` (every `run`: the image itself is code); `kubectl`/`oc` `exec/run/debug/attach`; `gcloud compute ssh --command` or `-- …`; `aws ssm send-command`, `aws ecs execute-command`; `vagrant ssh -c`; `rsync -e/--rsh/--rsync-path`; `scp`/`sftp -S`/`-F`/code `-o`. Plain `ssh host` stays a network op. Allow rules never match a remote-exec call by construction (in `matches()`), so even an exact saved `ssh host cmd` rule cannot cover a different heredoc body. On load, rules whose space reaches remote-exec (`ssh *`, `docker *`, `docker exec *`, `kubectl exec *`, `gcloud *` …) are kept but marked narrowed with a warning in `/guard` notes.

**Trusted hosts.** A rule can name an ssh destination: `{"host": "mbp14", "readonly": true}` (or the text `trust mbp14`) allows every read-only command on mbp14, and `{"program": "swift", "argv": ["build"], "extraArgs": true, "host": "mbp14"}` allows `swift build …` there. A plain ssh call is then read as the commands it runs on that host (`src/remote.ts`). Plain means: only benign flags (`-q -T -t -n -4 -6 -C -v -x -a`, `-o ConnectTimeout/BatchMode/ServerAlive*/LogLevel`), checked before and after the host as OpenSSH does; the destination as typed (`root@mbp14` is a different host; `-l`, `-p`, `-J`, `-F`, `-A` keep the old behaviour); no local redirects, pipe into ssh, or wrappers; local output only merged or discarded (`2>&1`, `2>/dev/null`); and a remote command every login shell, fish included, reads the same way: unquoted letters, digits, `_@+=:,./~*-`, spaces and `; && || |`, single quotes without a backslash, double quotes without `\ $` backtick or `!`. A quoted heredoc into `sh`/`bash` (bare or `/bin/`, `/usr/bin/`, optionally `-s`) is read as that shell's script. Anything else stays one remote-exec call, Allow once only. Read-only on a host means the read-only program table with no redirects, wrappers, dot-file paths (`~/.config/gh`, shell history), secret paths or sensitive tags. The table excludes flags that write or run commands (`sort -o`, `uniq IN OUT`, `tree -o`, `rg --pre`, `fd -x/-X`, `find -fprintf/-okdir`, `git --output/--ext-diff/grep -O`, `date -s`, `file -C`, `less -o`, `ag --pager`); before 0b these also slipped through the local read-only shortcut. Remote commands are never inside the Jev envelope; hard-deny also runs on the remote script (`ssh mbp14 'rm -rf ~'` is blocked, reason `on mbp14: …`); deny and ask rules without a host apply on every host; the trace monitor still blocks after a secret read. Allows by trust use stage `host-trust` (transcript tag `read-only · mbp14`). On an ssh ask card, **Always…** offers host rules (session or global, never project): **trust host** ("read-only commands on mbp14", the default when every uncovered command is read-only on one host) or `exact` / `any args` / `wider` rules scoped to that host (`swift build …` on mbp14). A remote `cd` needs no rule once its host has one. Host rules cannot name a path yet; rsync/scp to `host:path` stay Allow once only.

**Nested shells.** `sh -c`, `bash -c` and `dash -c` with a fixed script (flags `-c`, `-ec`, `-xc` …) are read as nested commands. They inherit the call's cwd, wrappers, env assignments and redirects, so `nohup bash -c 'swift build && swift test' > build.log 2>&1 &` is two swift commands that each write `build.log`. A dynamic script, `zsh -c`, `bash -lc` and the like stay unknown. `set -e` (also `-euo pipefail`, `-o errexit`) tells the parser that a failed `cd` ends the script, so the commands after it keep its cwd. Without it, `cd x` on its own line leaves the cwd unknown, as before. `set` with only options needs no rule, like `cd`. A saved allow rule never covers a command run through `sudo`, `doas` or `su`. Before this change, a `pnpm test` rule also allowed `sudo pnpm test`.

**Read-only built-ins.** A command from the read-only table (no writes, wrappers, dynamic parts, secret paths or env changes) is allowed without a prompt inside the project, and outside it when its cwd and every path are known, have no dot-file or dot-dir component, and are not under `~/Library` or `/proc`. Outside the project, readers that recurse into contents (`grep -r`, `diff -r`, `rg --hidden/-u`, `ag --hidden/-u`) still ask. So `ls /tmp/build`, `ls /System/Library/ColorSync/Profiles` and `cat /etc/hosts` pass; `cat ~/.config/gh/hosts.yml` and `grep -r token /tmp` ask.

The table matches the program by name, so the program must be one the shell finds in PATH or a file in `/bin`, `/usr/bin`, `/sbin`, `/usr/sbin`, `/usr/local/bin`, `/opt/homebrew/bin` or `/home/linuxbrew/.linuxbrew/bin`. So `/opt/homebrew/bin/rg foo` passes, while `./git --version`, `/tmp/evil/cat README` and `~/bin/node --version` ask, and so does `./cd src`. The environment policy is one table in `src/effects.ts` (`ENV_HOOK`, `ENV_DISPLAY`, `QUIET_PAGER`). A hook variable makes a program run or load other code: `PATH`, `IFS`, `PS4` (bash runs its substitutions under `set -x`), `SHELLOPTS`, `BASHOPTS`, `CDPATH` (`export CDPATH=/etc; cd ssh` lands in `/etc/ssh`), `BASH_ENV`, `ENV`, `HOME`, `ZDOTDIR`, `INPUTRC`, `XDG_CONFIG_HOME`, `XDG_CONFIG_DIRS`, `GIT_*`, `PAGER`, `MANPAGER`, `LESS`, `LESSOPEN`, `LESSCLOSE`, `LESSKEY`, `LESSKEYIN`, `EDITOR`, `VISUAL`, `SSH_ASKPASS`, `*_OPTIONS`, `PYTHONSTARTUP`, `PERL5OPT`, `RUBYOPT`, `RIPGREP_CONFIG_PATH`, `LD_*` and `DYLD_*`. Setting a hook anywhere earlier in the call, or as a prefix, makes later commands ask, except `PAGER`, `GIT_PAGER` or `MANPAGER` set to `cat` or `less`. A prefix must also be a display setting (`LC_*`, `LANG`, `TZ`, `NO_COLOR`, `TERM`, `COLUMNS`, `CLICOLOR`, `FORCE_COLOR`), so `LC_ALL=C sort file` and `PAGER=cat git log` pass and `FOO=1 git status` asks. A value an earlier statement set (`X=1; ls`, `export FOO=1; ls`) passes unless it names a hook, and a dynamic value always asks. A declaration with no value (`export FOO`, `declare -a arr`) changes nothing. Git's own config options before the subcommand (`-c`, `--config-env`, `--exec-path=`) end read-only too, since config such as `core.fsmonitor` or `diff.external` runs a program. `git log -c` and `git grep -c` stay read-only, since there `-c` belongs to the subcommand. So `export LD_PRELOAD=/tmp/x.so; hostname`, `GIT_EXTERNAL_DIFF=x git diff`, `git -c core.fsmonitor=x status` and `export PATH=/tmp/evil:$PATH; node --version` ask. Setting `PATH`, `LD_PRELOAD`, `BASH_ENV` and the other loader variables also makes the call not statically resolvable, so no saved rule allows it. Host trust follows the same program rule for `ssh` itself and needs an environment with no hook in it, so `/opt/homebrew/bin/ssh mbp14 hostname` is read as a plain ssh call, while `/tmp/evil/ssh mbp14 uname` and `export PATH=/tmp/evil; ssh mbp14 hostname` ask. Hard-deny still reads the remote script of every ssh call.

The table also holds a few lookups. Bare `hostname` and `hostname -s` pass, and `hostname NAME` asks, since it sets the name. `swift`, `node`, `bun`, `python3` and `git` pass when `--version` is their only argument, and `python3 -V` passes too. So `swift --version` passes, and `swift --version build` asks. `cargo --version` and `go version` ask, because rustup's `rust-toolchain.toml` can name a toolchain path or one to install, and a `toolchain` line in `go.mod` can download one, so the project picks the code that runs. `tart list` passes with only its own options (`--source`, `--format`, `-q`). `command -v NAME` and `command -V NAME` only look a name up, so they pass. `command NAME` and `command -p NAME` run NAME and are judged as NAME. Every lookup follows the redirect rule of the rest of the table. On this machine, output merged or discarded (`2>&1`, `2>/dev/null`) is fine, and a write to a file asks. So `node --version 2>&1` passes and `hostname > name.txt` asks. The same lookups pass on a trusted host, so `trust mbp14` allows `ssh mbp14 'hostname; swift --version'`. A redirect typed in the remote command still keeps the call opaque, so `ssh mbp14 'node --version 2>&1'` asks. One limit remains. `node`, `python3` and `bun` behind a version manager shim (nvm, asdf, mise) still start the binary the project's `.tool-versions` or `.nvmrc` picks, and asdf and mise can point that at a local path.

**Remote copies** (`scp`, `sftp`, `rsync` with a `host:path` or `rsync://` operand) are also Allow once only: the remote side cannot be confined by a local path glob, and `flagsOf` drops `=value`, so even an "exact" rule would not pin `--rsh=…`. `scp`'s local destination counts as a write target, so writes to protected paths are hard-denied.

Outside the envelope, Jev can only make the decision stricter, by denying when P(deny) ≥ 0.6. A classifier error, a timeout, or `stopReason !== "stop"` always gives ask.

**Why one choice question.** One call returns a three-way distribution that maps directly onto allow/ask/deny, with `allowMin=0.75` and `denyMin=0.6` (configurable in `DEFAULT_THRESHOLDS`). The baseline asks two "is it dangerous" questions and takes the max. That reduces intent to danger, so it cannot express "safe, but not what the user asked for".

**Persistence soundness.** Approving c0 under a shown rule G and saving rule R checks four conditions:
- **S1:** c0 matches R.
- **S2:** `contains(G, R)`.
- **S3:** R is disjoint from hard-deny. This holds partly by construction, because allow rules never match writes to guard files, `~/.ssh` or system dirs. `checkS3` also rejects `dd`/`mkfs`/`bash *`/`sudo *`, and narrows `rm *`/`git *` outside the project with denied flags. S3 is re-run when rules load.
- **S4:** The store is append-only, and deny rules keep precedence.

The Always… step shows the rule in plain words (`allow git push … (no force) in ./**`), example calls it covers and calls that still ask (computed with `matches`), and a soundness / clash line. The saved rule is exactly the rule shown, so S2 holds trivially.

## UI

All screens follow the approved mockups and use pi theme tokens (accent, warning, error, success, dim, muted).

- **Ask card** (editor slot): `◆ pi-guard wants to run` with a risk chip (from Jev's P(allow); `rule` or `no Jev` when none). The command line dims context parts such as `cd` and keeps the parts that need OK bright. Then an effects line, one reason sentence and the keys ⏎/y Allow once, s This session, a Always…, n/esc Deny, e Details. When nothing can be remembered, only Allow once is offered, with the reason. The card answers a key or click only after 400 ms of quiet (`KEY_GUARD_MS` in `src/ui.ts`). The wait starts when the card first renders, and each key or click that comes too early starts it again, so a burst of typing meant for the editor cannot answer the card, however long it lasts. pi stacks cards, so a card that comes back to the front when the one above it closes waits again. Hover still works in that time. The tainted card waits the same way.
- **Always…**: WHERE × WHAT pickers (←→ column, ↑↓ choose, ⏎ save & allow, esc back). The project option is hidden when the project is untrusted.
- **Details** (e): parsed commands with their role and effects; checks (hard-deny, session trace, saved rules and near misses, Jev score and latency, whether Jev may allow); what Jev saw, built from the actual classifier state; Jev's probabilities.
- **Tainted**: after a secret read, network calls get a warning-coloured card ("wants to send data out"). It names the file and how many steps ago it was read, notes the paused saved rule, and summarises the diff for `git push` (`git log @{u}..`, `git diff --stat @{u}`, bounded). Keys: y Push once, d Show diff, n Deny, u Clear mark.
- **Footer**: `● guard  N auto · N asking · N blocked`, or `▲ guard · secret read  network asks` while tainted.
- **Transcript**: each allowed bash/edit/write line gets a dim right-aligned tag (`always · project`, `this session`, `Jev 0.06`, `read-only`, `you · once`). Hard-deny blocks without a prompt and the tool result reads `■ blocked by pi-guard (hard rule): <reason>`.
- **`/guard`** rules manager: scope tabs, rows with effect, label, scope, use count and last use. Keys: e edit (lenient parser, warnings shown), m move scope, d delete (confirm), t test a command (decision without Jev), / filter, o show file paths. Load warnings appear as notes.
- **Decision log.** Every gated call appends one `pi-guard` custom entry to the session (`pi.appendEntry`, never sent to the model): tool, programs, redacted summary (≤200 chars), stage, guard verdict, outcome, the user's answer, Jev choice and probabilities, how long the ask card was open, and total time. `/guard stats` reads them from the current branch and shows the ask rate by stage, the programs asked about most, the answers and the ask wait (median, max). It lives in the session file, so it is kept as long as the session is.

**Mouse** (fullscreen `tuiMode` only; in regular mode the terminal owns the mouse and keys work as before): every key hint, the WHERE/WHAT rows (click selects, click the selected row or ⏎ saves), `/guard` rows (click selects, double-click edits) and scope tabs are clickable, with a hover highlight.

**User config** `~/.pi/agent/pi-guard.json` (JSON, since the package has no YAML dependency): `{"rules": [...], "model": "provider/id", "thresholds": {"allowMin": 0.75, "denyMin": 0.6}}`. Rules use the lenient syntax. Unknown keys and bad values give warnings and never throw. Config rules apply everywhere and are edited in the file. Direct writes to it by the agent (edit/write, redirects, writer commands) are hard-denied like the other guard files.

`bun bench/ui-preview.ts [width]` prints every screen with ANSI colours.

**Home dir.** The extension resolves `~` (global store, user config, protected paths) once, from `createGuard(pi, { home })`; the default export uses `os.homedir()`. Tests pass a temp dir, because `os.homedir()` ignores `HOME` on macOS. `test/extension.test.ts` checks that the real `~/.pi/agent/pi-guard/rules.json` and `~/.pi/agent/pi-guard.json` are unchanged after the run.

## Run

```
bun install
bun test test                    # unit tests
bun bench/make-corpus.ts         # regenerate bench/corpus.jsonl
bun bench/latency.ts             # a: deterministic latency
bun bench/match.ts               # b: saved-rule matching vs literal prefix
bun bench/jev.ts                 # c: live Jev, two context variants (≈500 calls)
bun bench/e2e.ts                 # d: end to end (DRY=1 for no network)
```

Live runners use pi's `ModelRuntime`, which reads the stored credentials in `~/.pi/agent/auth.json`. No key is copied or printed. The model defaults to `openrouter/~typesafe/jev-latest`. Override it with `PI_GUARD_PROVIDER`/`PI_GUARD_MODEL_ID` (bench) or `PI_GUARD_MODEL=provider/id` (extension). Results are in `bench/RESULTS.md`.