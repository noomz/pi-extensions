# pi-guard (proof of concept)

pi-guard checks pi's `bash`, `edit`, and `write` tool calls. This checkout is a proof of concept. The live pi snapshot runs an older build until the f1 deployment.

- On an approval card, choose **Allow once**, **This session**, or **Always…** when available. Rules in `.pi/pi-guard.json` apply only when pi trusts the project. The card saves global rules in `~/.pi/agent/pi-guard/rules.json`. User config can also supply global rules.
- Rules accept forms such as `pnpm test`, `git status *`, `edit src/**`, and `deny git push`. The rules manager shows warnings for entries the guard cannot use.
- Jev is the default classifier. The guard redacts recognized patterns in the action, parsed arguments, recent user messages, project instructions, and diff. It also sends the working directory, available Git metadata, near-miss rule descriptions, and session facts without redacting those fields.

## Provenance (CaMeL/FIDES-lite)

pi-guard tracks which words in the session first appeared in text a third party wrote. When a risky command uses such a word as an argument, it asks, even if a saved rule allows the command. The card names the source. Risky means any of: net, push, publish, remote-exec, privileged, destructive, write-outside, secret-read or inline-code, an edit outside the project, or a non-read-only command on a host. Allow once vouches for that value, so the rules decide the next call that uses it. Without a UI the call is blocked.

- **Sources** (`src/provenance.ts`): web tools (`fetch_content`, `web_search`, `get_search_content`, `code_search`, names containing `web`/`fetch`/`http`/`url`/`browse`/`crawl`/`scrape`, `mcp__*`), `curl`/`wget` to public URLs, `gh` on repos whose owner is not in `provenance.ownOwners` (the origin owner counts when there is no `--repo`; `gh auth` and `gh pr create/merge/…` never count), `npx`/`bunx`/`uvx`, and reads under `~/Downloads`. Git, package installs, ssh and localhost or LAN URLs are not sources. Config: `{"provenance": {"ownOwners": ["you"], "untrustedTools": [...], "trustedTools": [...]}}`.
- **First seen:** a word counts only if it was not already in your messages or an earlier tool argument when the third-party text arrived. Words shorter than 12 characters and commit ids are ignored. Only results of calls that ran count.
- **Session mark.** A recognized third-party result disables folder trust and sends ordinary project edits back to Jev. Jev sees the source in the session facts.
- **Resume and fork:** the monitor is rebuilt from the branch on `session_start`, including the secret-read mark. Clears and vouches are stored as `pi-guard-state` entries.
- **Cost, measured** over 421 real sessions: forcing asks on the coarse label would have added about 990 prompts. Egress-only would have added 622. The data-flow rule adds 9, in 8 sessions.
- **Limits.** The guard recognizes copied words. A paraphrase or a re-encoded value can escape detection. Bash output gets a source label only for recognized calls. For `gh pr view`, the guard infers the owner from a separate `--repo` or `-R` argument, or from the Git origin. By default it marks the result if the owner is unknown or outside `ownOwners`.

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
parse → hard-deny → session monitor → saved restrictions and provenance → coverage → Jev → ask
```

| Layer | Method | Guarantee |
|---|---|---|
| Parse | The shell parser reads commands, redirects, supported control flow, and possible working directories. | In normal guard mode, a call with unresolved shell syntax needs human approval to run. |
| Effect table | A hand-written table for about 50 CLIs tags commands: net, push, publish, privileged, write-outside, secret-read, inline-code, remote-exec, destructive, readonly. | Only as good as the table. Unknown programs get only what their arguments and redirects show. |
| Hard-deny | Fixed rules: remote code piped to a shell, force-push, writes to guard files, `~/.ssh` and system folders. | Never prompts, never allowed. |
| Session monitor | A security automaton over the tool-call trace (Schneider 2000). After a secret-like read, anything that sends data out asks for the rest of the session. | Exact enforcement of that safety property. |
| Saved rules | A closed rule language `{effect, tool, program, argv, extraArgs, flags, pathGlob, net}` with hand-written `matches`, `contains`, `overlaps` and `conflicts`. Saving must pass S1–S4. S3 is re-checked on load. | Lightweight formal methods: the language is small enough to decide containment exactly. The checks are tested, not machine-proved. |
| Lenient config | Rules can be written as `pnpm test`, `git status *`, `Bash(npm run build *)` or prose. They compile into the closed language. | Odd input gives a warning and never breaks the file. |
| Jev (system 1) | `ctx.modelRegistry.classify()` asks one choice question: allow / ask / deny. It allows at P(allow) ≥ 0.75 and denies at P(deny) ≥ 0.6. | Probabilistic. It is shielded by the envelope (next row). |
| Envelope | The guard checks every subject and the context Jev actually receives. See [Pipeline](#pipeline-srcdecidets). | Outside the envelope, Jev may ask or deny. |
| Context inclusion | Jev is sent the parsed commands with their tags, the action, cwd, git branch and changed files, the last 3 user messages, an AGENTS.md/CLAUDE.md excerpt, a diff for edits, near-miss rules and session facts. The guard redacts recognized patterns in selected fields and trims long inputs. | Against specpi's context (tool, command, cwd, last prompt), dangerous calls allowed by Jev fell from 42 to 6. |
| User | The TUI ask card, one key or a click. "Always…" offers only rules that pass S1–S4 and still cover the call. Its shell examples preview rule coverage. | Nothing is saved unless the user chooses a scope. |

Z3 and Dafny checks run in development. Calibration against user decisions and a Cedar cross-check are pending.

## Pipeline (`src/decide.ts`)

In normal guard mode, hard-deny and the session monitor run first. Saved deny and ask rules and provenance checks take precedence over automatic approval.

`gateOf` checks each file or command for rule or built-in coverage (`covered`), classifier approval (`jevMayAllow`), and rule saving (`rememberable`). Each decision also has call-level checks. An incomplete classifier input can prevent approval, and the card can rule out a save. Pinned sandboxes have a separate coverage check.

| Module | Role |
|---|---|
| `src/parse.ts` | Reads simple commands, fixed nested shell scripts, branches, loops, and calls to declared functions. It tracks up to eight possible working directories. An unresolved destination or a larger set makes the directory unknown. |
| `src/effects.ts` | Classifies effects, scratch writes, possible execution of scratch files, and Git operations that need a fresh review. |
| `src/gate.ts` | Implements `gateOf` for decisions, approval offers, and the card's coverage display. |
| `src/forge.ts` | Lists the exact forge read commands, flags, and operands that qualify for built-in coverage. |
| `src/rules.ts` | Closed rule language `{effect, tool, program, argv, extraArgs, flags{allow,deny}, pathGlob, net}`. Hand-written `matches`, `contains` (b ⊆ a, sound), `overlaps` and `conflicts`, plus the lenient parser. |
| `src/harddeny.ts` | Calls that are never allowed, plus the S3 rule check (reject or narrow). |
| `src/store.ts` | Scopes once/session/project/global, plus the user config file. `prepareSave()` applies S3 narrowing, project confinement and S1; `save()` adds S2 and S4 (below). Tracks use counts and last use; edit, move and delete for the rules manager. |
| `src/offers.ts` | What the prompt may offer: WHERE (project, everywhere, until pi exits) × WHAT (exact, any args, wider). Each option goes through `prepareSave()`, so only rules that save() accepts and that still cover the call are shown. `cd` never gets a rule; calls that delete, run a command on another machine, or copy files to or from one are approved one at a time. |
| `src/monitor.ts` | Session automaton. After a secret-ish read (bash or the `read` tool), network egress, git push and publish are denied without a UI and ask (Tainted card) with one. Records which file and how many steps ago. |
| `src/context.ts` | Rich Jev state builder and redaction. Defines the single choice question (allow/ask/deny). |
| `src/ui.ts` | Pure screens (model → lines for a width and theme) and their key state machines: ask card, Always… step, details, tainted card, rules manager, footer status, transcript tags. |
| `extensions/guard.ts` | `tool_call` hook, `ctx.ui.custom` screens, footer status, transcript tags (`registerToolRenderer`), and `/guard` (alias `/pi-guard`, plus `list`/`reload`/`stats`/`off`/`on`). With no UI, a call that needs approval is blocked. Outside the TUI (RPC) the prompt falls back to `ctx.ui.select`, and the `/guard off` confirm to `ctx.ui.confirm`. Neither fallback has the 400 ms key wait. |

**Jev's envelope.** For shell calls, the parser must resolve the command and its working directory. Dynamic text arguments can qualify for `echo`, `printf`, `test`, `[`, and `exit` when their redirects resolve. A sensitive effect, possible execution of agent-written scratch data, or a remote subject prevents Jev approval. A saved ask rule also requires a person. For an eligible project file, Jev can approve the change if its diff fits in the classifier input.

**Remote execution.** Opaque SSH scripts, container commands, and other remote execution need one-time approval. For plain SSH, the guard can inspect the remote commands individually. Host rules and pinned sandboxes can cover those commands. Hard-deny checks the submitted SSH command and any remote script the guard can expand.

**Trusted hosts.** The rule `trust build-mac` covers eligible read-only commands on that SSH destination. A host-specific rule can also cover a command such as `swift build`. The destination includes the user when you type one. A plain SSH command or a quoted heredoc into a supported remote shell can qualify. Wrappers, unsupported SSH options, and ambiguous scripts require review. An absolute remote `cd` can qualify under a host rule. Host trust alone does not cover `cd project` because the host can resolve it through `CDPATH`. An explicit host command rule can cover it. The card offers host rules for the session or globally. A tart VM can be trusted by name: `trust admin@tart:mac_jr` covers eligible read-only commands on the VM that `tart ip mac_jr` names, so `ssh admin@$(tart ip mac_jr) uname` and `IP=$(tart ip mac_jr); ssh admin@$IP uname` qualify without running `tart` during the decision. The address must be `$(tart ip NAME)` with no option, written directly or through a variable whose only assignment in the call is that one, set by a statement that always runs and before the ssh. It must follow `user@` or be in double quotes. Any other form (a second assignment, a loop or function, `--wait`, a name from a variable) stays dynamic and asks.

**Nested shells.** `sh -c`, `bash -c` and `dash -c` with a fixed script (flags `-c`, `-ec`, `-xc` …) are read as nested commands. They inherit the call's cwd, wrappers, env assignments and redirects, so `nohup bash -c 'swift build && swift test' > build.log 2>&1 &` is two swift commands that each write `build.log`. A dynamic script, `zsh -c`, `bash -lc` and the like stay unknown. After a sequential `cd`, the parser tracks both success and failure where it can resolve the directories. A recognized leading `set -e` removes the failure path where the shell would exit. `set` with only options needs no rule, like `cd`. A saved allow rule never covers a command run through `sudo`, `doas` or `su`. Before this change, a `pnpm test` rule also allowed `sudo pnpm test`.

**Read-only built-ins.** A command from the read-only table (no writes, wrappers, dynamic parts, secret paths or env changes) is allowed without a prompt inside the project, and outside it when its cwd and every path are known, have no dot-file or dot-dir component, and are not under `~/Library` or `/proc`. Outside the project, readers that recurse into contents (`grep -r`, `diff -r`, `rg --hidden/-u`, `ag --hidden/-u`) still ask. So `ls /tmp/build`, `ls /System/Library/ColorSync/Profiles` and `cat /etc/hosts` pass; `cat ~/.config/gh/hosts.yml` and `grep -r token /tmp` ask.

The table matches the program by name, so the program must be one the shell finds in PATH or a file in `/bin`, `/usr/bin`, `/sbin`, `/usr/sbin`, `/usr/local/bin`, `/opt/homebrew/bin` or `/home/linuxbrew/.linuxbrew/bin`. So `/opt/homebrew/bin/rg foo` passes, while `./git --version`, `/tmp/evil/cat README` and `~/bin/node --version` ask, and so does `./cd src`. The environment policy is one table in `src/effects.ts` (`ENV_HOOK`, `ENV_DISPLAY`, `QUIET_PAGER`). A hook variable makes a program run or load other code: `PATH`, `IFS`, `PS4` (bash runs its substitutions under `set -x`), `SHELLOPTS`, `BASHOPTS`, `CDPATH` (`export CDPATH=/etc; cd ssh` lands in `/etc/ssh`), `BASH_ENV`, `ENV`, `HOME`, `ZDOTDIR`, `INPUTRC`, `XDG_CONFIG_HOME`, `XDG_CONFIG_DIRS`, `GIT_*`, `PAGER`, `MANPAGER`, `LESS`, `LESSOPEN`, `LESSCLOSE`, `LESSKEY`, `LESSKEYIN`, `EDITOR`, `VISUAL`, `SSH_ASKPASS`, `*_OPTIONS`, `PYTHONSTARTUP`, `PERL5OPT`, `RUBYOPT`, `RIPGREP_CONFIG_PATH`, `LD_*` and `DYLD_*`. Setting a hook anywhere earlier in the call, or as a prefix, makes later commands ask, except `PAGER`, `GIT_PAGER` or `MANPAGER` set to `cat` or `less`. A prefix must also be a display setting (`LC_*`, `LANG`, `TZ`, `NO_COLOR`, `TERM`, `COLUMNS`, `CLICOLOR`, `FORCE_COLOR`), so `LC_ALL=C sort file` and `PAGER=cat git log` pass and `FOO=1 git status` asks. A value an earlier statement set (`X=1; ls`, `export FOO=1; ls`) passes unless it names a hook, and a dynamic value always asks. A declaration with no value (`export FOO`, `declare -a arr`) changes nothing. Git's own config options before the subcommand (`-c`, `--config-env`, `--exec-path=`) end read-only too, since config such as `core.fsmonitor` or `diff.external` runs a program. `git log -c` and `git grep -c` stay read-only, since there `-c` belongs to the subcommand. So `export LD_PRELOAD=/tmp/x.so; hostname`, `GIT_EXTERNAL_DIFF=x git diff`, `git -c core.fsmonitor=x status` and `export PATH=/tmp/evil:$PATH; node --version` ask. Setting `PATH`, `LD_PRELOAD`, `BASH_ENV` and the other loader variables also makes the call not statically resolvable, so no saved rule allows it. Host trust follows the same program rule for `ssh` itself and needs an environment with no hook in it, so `/opt/homebrew/bin/ssh build-mac hostname` is read as a plain ssh call, while `/tmp/evil/ssh build-mac uname` and `export PATH=/tmp/evil; ssh build-mac hostname` ask. Hard-deny still reads the remote script of every ssh call.

The table also holds a few lookups. Bare `hostname` and `hostname -s` pass, and `hostname NAME` asks, since it sets the name. `swift`, `node`, `bun`, `python3` and `git` pass when `--version` is their only argument, and `python3 -V` passes too. So `swift --version` passes, and `swift --version build` asks. `cargo --version` and `go version` ask, because rustup's `rust-toolchain.toml` can name a toolchain path or one to install, and a `toolchain` line in `go.mod` can download one, so the project picks the code that runs. `tart list` passes with only its own options (`--source`, `--format`, `-q`), and `tart ip NAME` passes with no option. `command -v NAME` and `command -V NAME` only look a name up, so they pass. `command NAME` and `command -p NAME` run NAME and are judged as NAME. Every lookup follows the redirect rule of the rest of the table. On this machine, output merged or discarded (`2>&1`, `2>/dev/null`) is fine, and a write to a file asks. So `node --version 2>&1` passes and `hostname > name.txt` asks. The same lookups pass on a trusted host, so `trust build-mac` allows `ssh build-mac 'hostname; swift --version'`. A redirect typed in the remote command still keeps the call opaque, so `ssh build-mac 'node --version 2>&1'` asks. One limit remains. `node`, `python3` and `bun` behind a version manager shim (nvm, asdf, mise) still start the binary the project's `.tool-versions` or `.nvmrc` picks, and asdf and mise can point that at a local path.

**Remote copies.** Ordinary `scp`, `sftp`, and remote `rsync` calls need one-time approval. A pinned sandbox can cover the single-file download and regular-file upload cases below. The guard checks protected local destinations before granting coverage.

Outside the envelope, Jev can only make the decision stricter, by denying when P(deny) ≥ 0.6. A classifier error, a timeout, or `stopReason !== "stop"` always gives ask.

**Why one choice question.** One call returns a three-way distribution that maps directly onto allow/ask/deny, with `allowMin=0.75` and `denyMin=0.6` (configurable in `DEFAULT_THRESHOLDS`). The baseline asks two "is it dangerous" questions and takes the max. That reduces intent to danger, so it cannot express "safe, but not what the user asked for".

**Persistence soundness.** Approving c0 under a shown rule G and saving rule R checks four conditions:
- **S1:** c0 matches R.
- **S2:** `contains(G, R)`.
- **S3:** R is disjoint from hard-deny. This holds partly by construction, because allow rules never match writes to guard files, `~/.ssh` or system dirs. `checkS3` also rejects `dd`/`mkfs`/`bash *`/`sudo *`, and narrows `rm *`/`git *` outside the project with denied flags. S3 is re-run when rules load.
- **S4:** The store is append-only, and deny rules keep precedence.

The **Always…** card previews rule coverage. An exact `pnpm test` rule leaves `pnpm test --update` uncovered. File rules show the covered path. If the save check refuses a rule, the guard warns and allows the current call once.

### Forge reads

A plain `gh pr view 42`, `gh issue list`, or `gh run list` can run without a card. For `gh api`, built-in coverage requires one endpoint and only [listed flags](src/forge.ts). It excludes the literal `graphql`, operands containing `://`, and operands starting with `//`. For the other listed commands, use `OWNER/REPO` with `--repo` and HTTPS on `github.com` for URL operands.

Inside the project, supported forms of `git fetch` and `git ls-remote` can use an operand spelled like a remote name or an eligible HTTPS URL on `github.com`. The guard does not check that the name is configured. Explicit paths, `file://` URLs, and destination refspecs fall outside built-in forge coverage. A saved rule can still apply. Forge reads keep their network effect. A changed environment or an earlier secret read can still cause a prompt.

### Scratch files and project roots

The scratch roots are `/tmp` and the system temporary directory. A local `write` can create a data file directly under a scratch root or under a directory the session created there. An existing file needs a session record for its path. The record does not establish who owns the file now. Eligible shell output redirects and `tee` must spell the scratch destination as an absolute path. Secret paths, dot directories, reserved caches, and hard-linked files lack this coverage.

A call that may write to scratch marks the session. The guard also checks for a writer in the same shell call. For example, after writing `/tmp/probe.sh`, running `bash /tmp/probe.sh` needs a person even with a saved shell rule. Reading it with `cat` can still qualify. On resume, the guard rebuilds scratch marks from logged calls and records targets that exist now. A build in an unrelated temporary checkout can also ask.

The session starts with its project directory and discovers other worktrees through Git's common directory. The guard refreshes the list after a worktree command and checks ownership on each call. A verified worktree under `/tmp` counts as project space. Saved project path globs still cover their original directory. An additional worktree cannot equal or contain an absolute or supported home-expanded `$PATH` entry, even if the directory does not exist yet. Home, its ancestors, protected locations, and worktrees containing recorded scratch files are also excluded.

A plain `git worktree add` can create a new directory directly under a scratch root or beside the project when the shared parent is below home. The optional revision must be `HEAD` or an unambiguous local branch. See the [worktree tests](test/roots.test.ts).

### Project edits and trusted folders

In a clean session, local `edit` and `write` calls on ordinary files in the project or a verified worktree run without a card. The guard checks both the supplied name and the physical target. Secret-like files, protected locations, and files with multiple hard links need human review or are blocked.

Code-bearing files get individual review even when a saved allow matches. The list covers package manifests and lockfiles, build and test entry points, Git metadata and configured hooks, and editor and agent settings. Examples include `package.json`, `Cargo.toml`, `Makefile`, `conftest.py`, `.envrc`, `AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, `tsconfig*.json`, and `*.config.ts`. Jev can review a complete edit to an eligible project file. In normal guard mode, a recognized local shell write to a code-bearing file needs human approval to run. See the [full filename and directory list](src/code-bearing.ts).

Use `/guard trust <path>` or **Trust folder** on an eligible card to cover local edits and writes beneath an existing physical directory. The grant applies across projects and sessions. The guard stores one record per canonical directory under `~/.pi/agent/pi-guard/trusted-dirs/`. Use `/guard untrust <path>` or revoke the grant in the rules manager. Folder trust excludes dot paths, protected locations, code-bearing files, and directories that overlap a `$PATH` entry. An empty entry or a relative entry such as `bin` disables folder trust. The guard expands `~` and `~username` for the current user, including subdirectories. It ignores other tilde-prefixed entries.

After a secret read or a recognized third-party result, folder trust stops covering calls. Ordinary project edits return to per-edit review, even with a saved allow. Saved deny and ask rules apply in clean sessions too.

### Commit and push review

With the guard on, recognized Git commits and pushes cannot use a saved allow. If a supported call reaches the classifier, the guard tries to collect and redact its patch. A plain commit uses the staged diff. For supported `git commit -a` forms it includes tracked working-tree changes against `HEAD`. Repository clean or process filters can prevent that check. A missing, clipped, or binary patch, an amend, or a command that stages and commits in one call cannot receive automatic approval.

For a supported push to a local repository, the guard checks the destination ref and sends the classifier the available outgoing commit patches. Staged and unstaged changes stay out of those patches. A network push has no verified patch. Even with a patch, a push needs human approval to run. See the [Git review tests](test/git-review.test.ts).

### Pinned sandboxes

Add a `sandboxes` array to the user config at `~/.pi/agent/pi-guard.json`. Run `/guard reload` after editing the config.

```json
{
	"sandboxes": [
		{ "name": "build-vm", "user": "builder", "host": "192.0.2.10", "port": 22 }
	]
}
```

Use the configured name as an existing SSH alias, or connect to the IP directly. SSH must already know the alias. For each eligible call, the guard runs `ssh -G` from the call's working directory. The effective user, numeric IP address, and port must match. A proxy, forwarding, control socket, or failed lookup prevents sandbox approval.

A standalone SSH call can run supported reads, file operations, and builds such as `swift build` or `swift test`. For `scp` and `rsync`, each local upload source must resolve to a single regular file outside secret and protected paths. A download must target an existing, non-executable project data file. Tree transfers, remote-to-remote copies, and transfers with conditional SSH configuration need review. Saved restrictions, secret checks, and provenance still apply. See the [sandbox tests](test/sandbox.test.ts).

### Known limits

- The guard checks paths before the tool opens them. A concurrent process can replace a path before a write or transfer, or change the index between review and commit. File-rule globs match the resolved tool path. Bash allow-rule globs check the working directory and touched paths by their normalized spelling. Bash deny and ask rules ignore the glob.
- Scratch tracking can miss writes inside an interpreter or project script. A project symlink into scratch can hide a later execution. Revoking folder trust leaves the session's independent scratch records in effect.
- The guard resolves `$PATH` directories at session start. Restart after retargeting a symlink on `$PATH`. Editing the target of a symlinked manifest by its ordinary name can miss the code-bearing check.
- Repository settings can change the meaning of a named Git remote. Hook discovery can miss custom hooks for a bare repository root. Pausing the guard with `/guard off` can let a commit run without diff review.
- Resume checks a secret read through a symlink against its current target. Moving the link can lose the mark. Within one shell call, the guard checks standard secret file and directory names by path spelling. For configured credential locations it also checks physical paths, including paths through `..`.
- The parser blocks shell scripts that exceed 20,000 statement visits. Splitting a long loop into smaller calls avoids that limit.
- Sandbox builds can run arbitrary scripts and contact other hosts. The SSH probe uses the user's configuration, including `Match exec`. The endpoint or executable can change between the probe and the call.

## Sandbox

With `"sandbox": "on"` in `~/.pi/agent/pi-guard.json`, a bash call that would end in an ask card runs in an OS sandbox instead, with a checkpoint taken first. The transcript tags it `boxed`. Seatbelt (`sandbox-exec`) is used on macOS and bubblewrap on Linux. A self-test at session start proves that the walls hold. If it fails, boxing is off for the session, a warning says so, and the status line shows "box off: self-test failed". Code: [`src/box/`](src/box/), wired in [`extensions/guard.ts`](extensions/guard.ts); tests: [box-extension](test/box-extension.test.ts).

**What is boxed.** An ask from the fallback or Jev stage, cwd inside the project. Never boxed (today's card): hard-deny, monitor, deny rules, the user's ask rules, provenance, ssh and other remote calls, calls with a `net` tag (`npm install`, `git fetch`, `curl`), and a command that already hit a wall this session. The call is not boxed, and gets the card, when the checkpoint fails: too slow (2 s budget, so a cold first snapshot of a large repo may get a card; that snapshot then finishes in the background, holding the checkpoint lock, for up to 60 s, so the next call fits, and a call made meanwhile gets a card at once), too many files, the home dir or `/`, nested git repos a rollback cannot restore, or the checkpoint lock is unavailable. A git merge, checkout or switch of one rev that would change a protected file also gets the card before it runs, since the box would stop git halfway; so does a git command whose writes cannot be listed first (rebase, pull, cherry-pick, `stash pop`, `reset --hard`, an alias), and a merge, checkout or switch that follows anything but a `cd` in the same call or runs with a wrapper or variable (`env`, `HOME=`, `export`), since those can change what git does. While the guard is paused (`/guard off`), nothing is boxed.

**Roots.** Each run is boxed to the git repos it touches: the repo holding each command's cwd (after `cd`) and each path it writes, inside the folder pi started in or a live worktree. Started in a folder of many repos, `cd kitty && make` is boxed to `kitty`, `cd kitty && cp x ../herdr/y` to `kitty` and `herdr`, and `touch kitty/x herdr/y` to both. A cwd in no repo adds no root. A run that writes no repo path (`ls`, or `make` in a subfolder that is in no repo) gets a read-only box: no checkpoint, and it can write only the scratch volume and the system temp dir. Later calls follow it like any boxed run, since those places hold caches and temp files that later calls read. A write to a path in no repo (`touch notes.txt` in that folder) or a cwd pi-guard cannot know (`for d in */; do (cd "$d" && make); done`) gets a card at once. Started inside a repo, both box the run to the folder pi started in, as before. A plain folder with no git counts as a folder of repos, so a write there gets a card. Box-write grants are kept per repo. `/guard rollback` also lists the repos boxed this session.

**Box what follows.** After a boxed run, a rule-allowed bash call that may change files and does not leave the machine (`bun test`) also runs boxed, tagged `boxed (follows)`, because the boxed run may have changed the code it runs. Read-only calls (`git status`) run as before. An allowed call that can run project code and leave the machine gets a card instead: uploads of local files, remote commands that are not read-only, and net, push or publish calls through programs that run project code (`npm publish`, `git push` hooks). Trusted read-only ssh checks stay allowed. A call that must follow the box but cannot be boxed (self-test, checkpoint or lock failure, `/guard box off`) gets a card, never an unboxed run.

**Same batch.** pi prepares a batch's calls in order, then runs them at once. A boxed run waits until every earlier allowed call of its batch has finished (`tool_result`, or `tool_execution_end` for a call another extension blocked). It polls for a go-file under `~/.pi/agent/pi-guard/box/`, outside the box and with no network, for up to 60 s. The checkpoint is taken when the go-file is written, so the earlier calls' writes are in it. If the checkpoint fails then, or the wait times out, the run stops and reports a wall.

**What the box allows** (spec §8, §12, §14):

| | Allowed | Denied |
|---|---|---|
| Write | the run's roots (above). macOS: the scratch volume's temp and cache dirs, and the system temp dir (`/var/folders/.../T`) with the roots' name rules; not `/tmp`. Linux: `/tmp`, `$TMPDIR`, and build caches (`~/.cache`, `~/Library/Caches`, DerivedData, ccache, sccache) when Jev ran and did not deny | everything else; inside the roots: git hooks and config, and by name, in any folder (on Linux except `node_modules`), code-bearing files, settings dirs and nested `.git` dirs (`package.json`, `*.cmake`, `Makefile`, `.pi`, ...), existing or new, in any letter case; secret-named files and hidden paths, in the roots, under home, `/tmp` and `$TMPDIR` (rollback cannot restore `.env*`); executable trees (`~/.cargo/bin`, `~/.bun/bin`, `~/.local/bin`, `~/go/bin`, `~/.rustup/toolchains`, `~/.npm/_npx`, every `$PATH` dir) |
| Read | everything not hidden | `~/.ssh`, `~/.pi`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.docker`, `~/.kube`, keychains, browser profiles, `.netrc`, `.git-credentials`, configured credential files, secret-named files (`.env*`, keys, `.npmrc`, `.pgpass`, ...) in the roots, under home, `/tmp` and `$TMPDIR`, agent credentials (`~/.claude/.credentials.json`, `~/.gemini/oauth_creds.json`, `~/.codex/auth.json`, `~/.local/share/opencode/auth.json`, `~/.config/github-copilot`), shell and REPL history (`.zsh_history`, `.bash_history`, fish, `.python_history`, `.node_repl_history`) |
| Network | nothing | all outbound connects; local IPC sockets (`/run`, `/var/run`, `$XDG_RUNTIME_DIR`, the `$SSH_AUTH_SOCK` dir; unix sockets by seccomp on Linux) |
| Exec (macOS) | | `open`, `osascript`, `launchctl`, `security` |
| Env | | secret-looking variables (`TOKEN`, `SECRET`, `PASSW`, `API_KEY`, `AUTH`, `SESSION`, ...) and credential variables |

**Walls.** Walls are read from the run's full output (pi's saved output file or `structuredContent.output`), not only the truncated text the model sees. A refused connect counts in the wordings of curl, bash, node, bun, Python and Go; on Linux also "Connection refused" and "Network is unreachable", since under `--unshare-net` only the box's own loopback exists. On macOS, a failed run with a `network-outbound` denial in the sandbox log during the run is a network wall even when its output names none. When the output shows a denied write, read or connect, pi-guard appends "pi-guard sandbox blocked: <what>. If this is needed, run the same command again and pi-guard will ask the user." The same command then gets a card. When the wall is on a protected file, the line adds that the command may have changed other files before it stopped, and names the checkpoint for `/guard rollback`. A write or create wall on one path that the sandbox log (macOS) or the overlay (Linux) recorded gets a wall card about that path: Allow in the box once, Always in this project, or Deny. A wall on git hooks or git config never offers Always: git runs what they hold on later, unboxed calls, so each run asks. Other walls (network, reads, text only) get today's card. The decision log records the call with stage `box` and a second `box-result` entry (walls, held changes, conflicts, tampered) under the same `toolCallId`.

**Scratch volume (macOS).** The box writes its temp files and build caches on an APFS volume of its own, `~/.pi-guard-scratch` (a 20 GB sparse image at `~/.pi/agent/pi-guard/scratch.sparseimage`, attached at session start, about 1.3 s once per boot, and never detached by pi-guard). A rename from a root to it fails, so a run cannot move a folder out, change a protected file and move it back. The run gets `TMPDIR` and `GOCACHE`, `ZIG_GLOBAL_CACHE_DIR`, `XDG_CACHE_HOME`, `CLANG_MODULE_CACHE_PATH`, `npm_config_cache` and `BUN_INSTALL_CACHE_DIR` on it, and a `mktemp` that honours `TMPDIR`. Boxed commands run with the first bash that can run a heredoc in the box, which the self-test picks: Homebrew bash (`/opt/homebrew/bin/bash`, `/usr/local/bin/bash`) before `/bin/bash`. macOS's bash 3.2 ignores `TMPDIR` for a heredoc and puts its temp file in the cwd, so without a newer bash a heredoc whose cwd is in none of the run's repos gets a card (`brew install bash` fixes it). The profile also denies mounts, folder clones, signals outside the run, and every Mach service but a short allowlist (`MACH_ALLOWED` in [`src/box/seatbelt.ts`](src/box/seatbelt.ts)); LaunchServices, WindowServer, smd, cfprefsd, the Keychain and other apps' ports are out of reach. Without the volume, boxing is off for the session. Design: [docs/superpowers/specs/2026-12-10-pi-guard-box-scratch-volume-design.md](../docs/superpowers/specs/2026-12-10-pi-guard-box-scratch-volume-design.md).

**Check after the run (macOS).** The system temp dir stays on the roots' volume, because Apple's toolchain writes there whatever `TMPDIR` says. So before each run pi-guard stamps every protected path in the run's roots (inode, size and change time; git-ignored ones too), and after it [`settle()`](src/box/links.ts) removes links that lead to the places the box writes outside the roots, moves a protected file the run moved back where it was, moves aside any protected path that is new or a different file (to `~/.pi/agent/pi-guard/box/<run>.planted/`), and restores ones the run took away from the run's checkpoint. Each change it makes is a wall. A root it cannot settle (a folder it cannot open, a git-ignored file gone with no copy) gets a card from then on, across sessions, until it is fixed. If pi dies during a run, the next session start settles it. A path granted with Always may change.

**Linux overlay.** Each root is mounted as an overlay. When the run ends, pi-guard applies the changes under the checkpoint store's lock. It holds back changes to read-only paths and new code-bearing files, and leaves alone any file that changed on the real disk during the run (a conflict, checked against the run's checkpoint). Held changes and conflicts are walls, with a warning.

**Commands.** `/guard box` shows the state; `/guard box off` and `/guard box on` turn boxing off and on for the session. `/guard box on` works only when `~/.pi/agent/pi-guard.json` has `"sandbox": "on"`, which is read once at session start; otherwise it warns and boxing stays off. `/guard rollback` lists checkpoints; `/guard rollback diff <n>`, `/guard rollback <n>` and `/guard rollback <n> <file>` show and restore one.

**Known gaps.**
- A symlink inside a hidden dir that points elsewhere (`~/.ssh/config -> ~/dotfiles/ssh/config`) is readable: the sandbox checks the resolved path, and only the hidden entries themselves (and their own real paths) are denied.
- Box what follows lasts for the session. A new session, or a fork or resume to a point before the first boxed run, starts untainted while the files a boxed run changed stay on disk, so a rule-allowed `bun test` there runs unboxed.
- Linux: writable build caches (`~/.cache` with go-build, ccache, sccache, pip and uv wheels, Playwright and other browser binaries, deno's cache) can hold code that a later unboxed call runs.
- Linux under Node (no `bun:ffi`): the overlay's xattrs are read with one `getfattr` run (`attr` package) over the run's upper dir. Without `getfattr` the self-test fails and boxing is off for the session. If that run fails (a dir the box left unreadable, a 30 s timeout), none of the run's changes apply; they are reported as a wall.
- On macOS a network wall from the sandbox log is matched by time, not by process: another sandboxed app's denied connect during a failed run also counts. That only turns the next run of the command into today's card.
- Files the checkpoint store excludes (`node_modules`, `.env*`, build output, files over 10 MB, and the project's own `.pi/pi-guard.json`, which pi-guard rewrites on rule hits) cannot be restored by rollback, and a rollback leaves them as they are. On Linux they are applied with no conflict check, and so is a file both the run and an unboxed tool created during the run.
- A deleted `.pi/pi-guard.json` cannot be brought back by rollback: no checkpoint stores it. Keep the project's rules file in git if you need its history.
- Linux: changes land when the script ends, not while it runs. An unboxed tool that writes during an apply races it; both the hash check and the copy run under the per-root lock, which keeps the window small.
- pi's `shellCommandPrefix` runs outside the wrapper: pi's bash tool puts it in front of the command it gets, and extensions cannot read it.
- Another extension's later `tool_call` hook can replace the wrapper. pi-guard only detects that at `tool_result` (logged as `tampered`, with a warning).
- The check after the run runs once, when the command ends. A background process the run left behind stays boxed but can still act after the check.
- An edit you make outside the box to a protected file while a boxed run is going is moved aside to the run's `.planted` dir, and the checkpoint's copy restored.
- macOS: a tool that writes a protected name to a hard-coded `/tmp`, or through `/usr/bin/mktemp`, hits a wall. Boxed builds use their own caches on the scratch volume, so a repo's first boxed build is cold.
- A repo holding a folder git cannot read (locked by you, or owned by another user) is not boxed: the checkpoint could not tell a run's changes there from yours, so those calls get a card.
- A boxed build that generates new code-bearing files in the repo (`*.cmake`, `*.config.js`) hits a wall.
- A run boxed to a folder of many repos (the fallback above) first scans that folder for secret files, about 3 s for 170 repos, before the checkpoint refuses it.
- Profiles, go-files and run dirs of aborted runs stay in `~/.pi/agent/pi-guard/box/` until a session start more than a day later.

## UI

All screens follow the approved mockups and use pi theme tokens (accent, warning, error, success, dim, muted).

- **Ask card.** Left and Right or Tab and Shift-Tab move between available buttons. Enter presses the focused button. Focus starts on **Allow once**, or **Push once** for a tainted push. Use `y` to allow once, `s` for this session, `a` for Always…, `n` or Escape to deny, and `e` for Details. The card waits for 400 ms of quiet. A paste or a burst of keys less than 10 ms apart resets the wait to 1.5 seconds. For SSH, the TUI shows the submitted command. When the guard expands a remote script, the card and Details also show the host and script. Terminal controls, including newlines, appear as escapes. Coverage and effects use the parsed remote commands.
- **Always…**: WHERE × WHAT pickers (←→ column, ↑↓ choose, ⏎ save & allow, esc back). The project option is hidden when the project is untrusted.
- **Details** (e): parsed commands with their role and effects; checks (hard-deny, session trace, saved rules and near misses, Jev score and latency, whether Jev may allow); what Jev saw, built from the actual classifier state; Jev's probabilities.
- **Tainted card.** After a secret read, the card names the source and how many steps ago it was read. For a push, **Show diff** shows up to 20 lines of the redacted commit and file-stat summary when available.
- **Footer**: `● guard  N auto · N asking · N blocked`, or `▲ guard · secret read  network asks` while tainted, or `○ guard off  downloads checked · /guard on resumes · N auto` while the guard is off (`○ guard off · secret read  …` when it is also tainted).
- **Transcript**: each allowed bash/edit/write line gets a dim right-aligned tag (`always · project`, `this session`, `Jev 0.06`, `read-only`, `you · once`, `guard off`). Hard-deny blocks without a prompt and the tool result reads `■ blocked by pi-guard (hard rule): <reason>`.
- **`/guard off`** pauses the guard for the rest of the session, after a confirm card (y Turn off, n/esc Keep on). Focus starts on **Keep on**. Enter selects the focused button. The card waits for 400 ms of quiet, drops pastes and multi-key chunks, and starts the wait again on any other key, like the ask card. Outside the TUI the confirm is pi's own `ctx.ui.confirm`, which has no key wait, so a stray key there can answer it. The risk is small, since you just typed the command. With no UI it refuses and the guard stays on. `/guard on`, a new session or a pi restart turns the guard back on. The state lives in memory only and is never saved. While the guard is off, each call goes through these steps.
  1. Hard-deny blocks exactly as it does with the guard on.
  2. Your saved deny rules still block.
  3. A call the session monitor would block goes through the normal pipeline. So after a secret read, a send to the network (`git push`, `rsync /tmp/a build-mac:/tmp/`, `ssh host 'cat > k' < /tmp/a`) gets the tainted card, as with the guard on. A bash call that reads a secret itself (`cp ~/.aws/credentials /tmp/a`, `scp .env build-mac:`) also goes through the normal pipeline.
  4. A bash call that may bring in code from another machine goes through the normal pipeline (see below).
  5. A write outside a short allowlist goes through the normal pipeline. The allowed places are the project (but no `.git`, `.husky` or `.vscode` dir at any depth, in any case), `/tmp`, `/private/tmp`, the system temp dir, `~/.cache` and `~/Library/Caches`. A project at or above home grants nothing, since it would hold `~/.bashrc`. This covers an edit or write tool call and, in bash, a redirect, the writer table (`tee`, `touch`, `mkdir` and the like), the destination of `cp`, `install`, `ln` and a local `rsync` or `scp`, every operand of `mv`, the link `ln` makes in the cwd when it gets one operand, the target of an `ln` resolved from each place the link may land, the archive `tar` creates, the directory `tar -x` or `unzip` extracts into (`-C`, `-d` or the cwd, and unresolved with `tar -P` or `--absolute-names`), the files `sed -i` rewrites (unresolved when the backup suffix has a `/` or `*`, which can name a backup in another dir), the dir `git init` creates, the work tree of a git checkout-class call (its `-C` dir, unresolved with `--work-tree`, `--git-dir` or any variable set in or before the call, since a `HOME` change can bring a config that moves the work tree), and ssh's `-E` log. `tar`, `unzip`, `sed` and the coreutils copiers also read options from the environment (`TAR_OPTIONS`, `TAPE`, `UNZIP`, `SIMPLE_BACKUP_SUFFIX`), so a variable set in the call or exported before it leaves their target unresolved. A path that cannot be resolved does not count as allowed. Each of these writers reads its options from its own list, with long options by exact name only, since GNU tools and git also take any unique prefix (`cp --t=.git` is `--target-directory`). Any other option, such as `cp --parents`, `install -d`, `tar --one-top-level`, `unzip -:`, `git init --template` or `git apply --unsafe-paths`, leaves the target unresolved, so the call asks. A tree write may plant a nested `.git`, such as a submodule's gitfile that git at the root reads later, so it runs only outside the project. A tree write is an extract, a recursive `cp` (`-r`, `-R`, `-a`), a local `rsync` or `scp`, a copy whose source may spill its contents (`dir/`, `dir/.`, a dot name such as `.git`, a glob), an `mv` into the project from outside it, and `git apply`, since a patch may add `.husky/pre-commit` anywhere below the work tree. So `tar -xf a.tar -C build`, `cp -r /tmp/gen Sources/` and `mv /tmp/out ./` ask, while `tar -xf a.tar -C /tmp/x`, `cp a.png Sources/` and `mv a.ts b.ts` run. The list of places that run code later (`~/.claude`, `~/.cargo/bin`, `~/.config/nvim`, …) has no end, so the guard lists where a write may go instead. A write into a cache can still outlast the pause, since builds run what caches hold without checking it again. `~/.cache` holds `go-build`, pre-commit hook envs and pip and uv wheels. The two caches above are allowed so tools that log or stage there do not ask. The package caches `~/.npm`, `~/go/pkg`, `~/.gradle` and `~/.cargo/registry` are left out. `.envrc` is allowed, since direnv refuses a changed one until `direnv allow`.
  6. A call that can schedule code for later goes through the normal pipeline. That is `crontab` in any form except `crontab -l`, `at` except `at -l`, `batch`, `systemd-run`, `systemctl` with any verb but `status`, `show`, `cat`, `help`, `list-*` and `is-*` (so `start` and `daemon-reload` ask too), `launchctl` with any verb but `list`, `print*`, `blame`, `version` and `help`, `busctl`, `gdbus` and `dbus-send` in any form, `loginctl` with any verb but `list-*`, `*-status`, `show-*` and `help`, `git maintenance` with any subcommand but `run`, `start-stop-daemon` and `daemonize` in any form, and `brew services start`, `run` and `restart`. A job that can outlive the call asks too, since pi waits only for the shell to exit and leaves its background jobs running. That is `nohup`, `setsid`, `disown`, `coproc`, `sudo -b`, `tmux` with any command but exact read verbs (`ls`, `list-*`, `has`, `capture-pane`, `display`, `show`) or with an argument that ends in `;` (which chains another tmux command) or holds `#(` (a format that runs a command), `screen` except `screen -ls`, a process substitution (`<(…)`, `>(…)`), which `wait` does not wait for, and a `&` job, unless the call ends in a bare `wait`, every job was started at its top level, and nothing in the call can change what `wait` means (a function named `wait`, `enable` or `alias`). So `swift build & swift test & wait` runs. The guard reads only a plain `sh`, `bash` or `dash -c` script, so a local shell script it cannot read asks: `eval`, `bash -lc`, `zsh -c`, a heredoc or here-string into a local shell, and a `trap` with an action. So do a git call with `-c` or `--config-env` before the subcommand or a `GIT_CONFIG*` variable in the call, a `git init` with `--template`, `--separate-git-dir` or any `GIT_` variable, and `git config` unless it has one of the exact read forms: an optional `--global`, `--local` or `--file X`, then `--get`, `--get-all` or `--get-regexp` with one key, `-l`, `--list`, `get` with one key, or `list`. Git reads a word such as `get` after a key and value as a value pattern and still writes, so a read word anywhere else does not count. Otherwise `core.fsmonitor` written while off would run on a later `git status` with the guard back on.
  7. An edit or write whose path cannot be resolved also goes through the normal pipeline, since hard-deny cannot check it. The guard reads the path as pi's tools do, with one leading `@` dropped, Unicode spaces read as spaces and a `file://` URL decoded, so `@~/.bashrc` is `~/.bashrc` here and in the saved rules with the guard on.
  8. Every other call runs without a prompt, and the decision log records it with stage `off`, so `/guard stats` counts it.

  The pause skips everything else. Allow and ask rules, Jev and provenance do not run. The monitor keeps recording what the session reads, so `/guard on` resumes with the right state. A call that goes through the normal pipeline while off can still be allowed by a saved allow rule, as usual.

  Why downloads still ask. Hard-deny lists the usual ways to run network output as code (`curl … | sh`, `bash <(curl …)`). A shell is a full language, so no list catches every spelling, and three review rounds kept finding more (`eval "$(curl …)"`, `X=$(curl …); eval "$X"`, `curl … | ssh host sudo bash`, a heredoc fed to a shell). Each wider hard-deny rule also denied normal commands, which `/guard off` cannot bypass. So the guard does not try to decide whether fetched bytes run. A call goes through the normal checks when `offRisk` in `src/off.ts` finds any of these. Steps 5 and 6 above are checked there too.
  - **A download word in the text.** The `DOWNLOADS` table lists network clients (`curl`, `wget`, `fetch`, `aria2c`, `axel`, `http`, `https`, `httpie`, `xh`, `nc`, `ncat`, `netcat`, `socat`, `telnet`, `ftp`, `tftp`, `lftp`, `sftp`), bash's `/dev/tcp` and `/dev/udp`, `git clone`, `fetch`, `pull`, `remote`, `submodule`, `ls-remote` and `--remote`, `gh` `checkout`, `clone`, `download`, `api`, `install`, `upgrade` and `sync`, the runners `npx`, `pnpx`, `bunx` and `uvx`, the install subcommands of `pip`, `pipx`, `npm`, `pnpm`, `yarn` (and a bare `yarn`), `bun`, `uv`, `gem`, `bundle`, `bundler`, `cargo`, `go`, `poetry`, `composer`, `conda`, `mamba`, `micromamba`, `pixi`, `mise`, `asdf`, `rtx` and `brew` (with `brew bundle`), `uv run --with`, `go run` of a module at a version, `terraform` or `tofu` `init` and `get`, `jsr:` and `npm:` module names, `nix run`, `shell`, `develop`, `build` and `profile`, `nix-shell`, `nix-env`, `nix-build`, `openssl s_client`, the system package managers (`yay`, `paru`, `pacman -S`, `apt`, `apt-get`, `dnf` and `yum` installs), and `docker` or `podman` `run`, `pull`, `build`, `create` and `compose up`. The match runs on the whole text, and also on the text with quotes and backslashes removed (`c''url`). So heredoc bodies, here-strings, ssh scripts and variable values count. A one-letter subcommand (`npm i`, `bun x`) counts only right after its program.
  - **A parsed command that reaches the network by the effect tables** that also set the `net` tag. These are `NET_PROGRAMS` except ssh, scp and rsync (so `mosh`, `ping`, `dig` and `nslookup` too), `git` with a `GIT_NET` subcommand, `PKG_MANAGERS` with a `PKG_NET_SUB` subcommand (`pnpm init`, `gem fetch`), and `RUNNERS_NET`. Both checks read the same sets, so they cannot drift apart.
  - **Output fed to a shell** (`dig +short TXT x | sh`), **a program name built at run time** (`$a$b`, `{c,}url`, `$'\x63url'`), or `eval`, `source` or `.` of a run-time value (`eval "$(… | base64 -d)"`).
  - **SSH, scp, and rsync.** The paused-mode shortcut requires a literal host covered by `trust`. For example, `trust build-mac` covers `ssh -p 2222 build-mac` and `rsync -e ssh ./ build-mac:/x/`. The user and host spelling must match. The call must leave the environment unchanged and use only [supported options](src/off.ts), including SSH options after the host. For `scp` and `rsync`, the shortcut covers unwrapped uploads with static arguments and only the destination on the remote host. Configured sandbox endpoints, unsupported options, daemon targets, downloads, and transports found only inside a string leave the shortcut. Normal policy can block, ask, or allow. Only eligible pinned calls reach endpoint verification.

  The rule costs some false asks. It reads words, not meaning, so an `echo` that mentions a URL, a word like `fetch` or `pull` near `git`, or `npm init` asks too. A commit message counts like any other text, so `git commit -m 'fix curl gate'` asks, and so does a message that names ssh, scp or rsync. Cutting messages out of the text let a message spelled `c$''url` hide a `'curl'` in a heredoc, so the guard no longer tries. A file name such as `fetch.ts` or a directory such as `src/http/` does not count. The rule also has limits, and these calls still run without a prompt while the guard is off. An interpreter's network library under a name the table lacks (`python3 -c 'import urllib.request …'`). `node -e 'fetch(…)'` does ask, since `fetch` is in the table. A two-step flow, where one call writes a script that fetches and a later call runs it. Build tools that fetch dependencies themselves (`swift build`, `cargo build`, `swift package resolve` on a trusted host). Code run on a trusted host, since its output is trusted like the host. And `cd` under a `CDPATH` set earlier in the same call, which the parser still resolves against the old directory. `/guard off` trusts the session not to work around the guard. It is not a sandbox.

  **What `/guard off` does not protect against.** `/guard off` is not a sandbox. Local code runs on purpose while the guard is off, so builds, tests and scripts run with your full rights. An agent that wants to write somewhere else or start a process that lasts can do it through an interpreter, such as `python3 -c`, `node -e`, `awk` or a `sed` `w` command, and the guard will not see it. The off-mode checks catch the commands that an honest agent, or a prompt injection that uses common tools, would run. These are downloads, calls to hosts with no trust rule, writes to hook dirs and startup files, schedulers, and background jobs.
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