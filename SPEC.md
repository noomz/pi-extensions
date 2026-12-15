# SPEC: pi-guard reusable script guidance and checksum-verified script allowlist

## §G

Suggest standalone reusable scripts over inline code in `pi-guard`, and allowlist local script invocations pinned to SHA-256 content checksums so modified scripts always re-prompt.

## §C

- Repo package: `pi-guard/` (TypeScript ESM, Bun runtime/test runner, `@earendil-works/pi-coding-agent`, `@earendil-works/pi-tui`, `sh-syntax`).
- Verification commands (run from `pi-guard/`):
  - Every task (`T1`..`T7`) ! `bunx tsc --noEmit` exits 0 AND its targeted `bun test ...` file(s) exit 0.
  - Per-task targeted test runs:
    - `T1`: `bun test test/scripts.test.ts`
    - `T2`: `bun test test/scripts.test.ts test/store.test.ts`
    - `T3`: `bun test test/parse.test.ts test/suggest.test.ts`
    - `T4`: `bun test test/decide-scripts.test.ts test/gate.test.ts test/provenance.test.ts test/paused.test.ts test/box-boxable.test.ts`
    - `T5`: `bun test test/offers.test.ts test/ui.test.ts`
    - `T6`: `bun test test/extension.test.ts test/box-extension.test.ts`
    - `T7`: full suite `bunx tsc --noEmit && bun test test` (includes `test/rules.test.ts`, `test/props.test.ts`, `test/z3.test.ts` via npm `z3-solver`, and `test/dafny.test.ts` when Dafny 4.11 binary `DAFNY` / `~/.local/opt/dafny/dafny` or compiled `test/dafny/build/model.cjs` is present; note `test/dafny/build/` is gitignored in `pi-guard/.gitignore`, so hosts without Dafny 4.11 run `bunx tsc --noEmit && bun test --path-ignore-patterns=test/dafny.test.ts test` and confirm `git diff` leaves `pi-guard/src/rules.ts` and `pi-guard/proofs/` untouched). Note: sandboxed environments blocking `~/.gitconfig` or nested `sandbox-exec` require unsandboxed/host run for git/seatbelt tests.
- Closed `Rule` boundary: `pi-guard/src/rules.ts` (`Rule`, `matches`, `contains`, `overlaps`, `conflicts`) stays closed and unchanged; checksum-pinned scripts live in dedicated `ScriptEntry` model (`pi-guard/src/scripts.ts`) so Dafny proofs (`proofs/*.dfy`) and Z3 oracle (`test/z3.test.ts`) stay intact.
- Persistence files:
  - Project scope: `<root>/.pi/pi-guard.json` top-level `"scripts": [...]` (already protected by `isGuardPath`; loaded/saved only when `ctx.isProjectTrusted()`). Persisted with root-relative POSIX `path` and rebased against `physical(env.root)` on load.
  - Global scope: `~/.pi/agent/pi-guard/rules.json` top-level `"scripts": [...]` (alongside `"rules"` and `"box"`, atomic tmp+rename via `nodeFs.writeFile`). Persisted with canonical absolute `path`.
  - User config: `~/.pi/agent/pi-guard.json` optional `"scripts": [...]` (`source: "config"`, read-only) and `"suggestScripts": boolean` (default `true`).
  - Session scope: in-memory on `RuleStore` for session lifetime.
- Hash + file limits: SHA-256 hex formatted `"sha256:<64-lowercase-hex>"`; max script file size `10 * 1024 * 1024` bytes (`MAX_SCRIPT_BYTES`); single-fd nonblocking open (`O_RDONLY | O_NONBLOCK | O_NOFOLLOW`) + `fstatSync` before reading bytes + `readFileSync` on fd; regular file with `nlink === 1` only.
- Human-only allowlisting: `pi-guard` registers `⊥` LLM-callable tool that adds, updates, or removes script allowlists; only human ask-card choices or `/guard` commands mutate allowlists.
- Non-goals:
  - Hashing remote scripts over SSH (`s.host !== undefined` stays out of scope).
  - Hashing transitive imports/sourced modules (`source`, `import`, `require`) beyond entry-point script bytes.
  - Auto-creating script files on the agent's behalf.
- Known limits (document in `pi-guard/README.md`):
  - Checksum covers entry-point script bytes at `tool_call` preflight; external concurrent modification outside pi between preflight and `execve` (TOCTOU) or edits to dynamically imported helper modules are not caught by entry-point hashing alone.
  - Static invocation checks cover CLI arguments, redirects, cwd, and runner-level rules/tags only; they do not inspect internal commands inside the script body (hidden writes, internal network calls, or wrapped `deny`/`ask` operations). With `allowArgs: true`, the script body controls how passed arguments are used. OS sandbox (`"sandbox": "on"`) remains the containment layer for script side effects.
  - Inherited host shell environment variables are treated as the user's baseline; `pi-guard` blocks non-display environment assignments and exports added inside the bash call.

## §I

### `I.scripts` (`pi-guard/src/scripts.ts`)

- Types:
  - `ScriptScope = "session" | "project" | "global"`
  - `Sha256Digest = \`sha256:${string}\`` (validated `/^sha256:[0-9a-f]{64}$/`)
  - `ScriptEntry`: `{ path: string; invocationPath?: string; sha256: Sha256Digest; runner: string | null; runnerFlags: string[]; allowArgs: boolean; exactArgs?: string[]; pathGlob?: string; net?: boolean; scope: ScriptScope; source?: "config"; conflict?: true; savedAt?: string; hits?: number; lastUsed?: string; approved?: string; bytes?: number }`
  - `ScriptCandidate = Omit<ScriptEntry, "scope" | "savedAt" | "source" | "conflict" | "hits" | "lastUsed" | "approved">`
  - `ScriptTarget`: `{ runner: string | null; rawPath: string; invocationPath: string; path: string; realPath: string | null; runnerFlags: string[]; scriptArgs: string[] }`
  - `PendingMutation = { kind: "file"; path: string } | { kind: "bash" }`
  - `ScriptMatch`:
    - `{ status: "none" }`
    - `{ status: "allow"; entry: ScriptEntry; sha256: Sha256Digest; target: ScriptTarget }`
    - `{ status: "changed"; entry: ScriptEntry; expectedSha256: Sha256Digest; actualSha256: Sha256Digest; target: ScriptTarget; reason: string }`
    - `{ status: "unverifiable"; entry?: ScriptEntry; target?: ScriptTarget; reason: string }`
  - `ScriptDiskStatus = { status: "ok" | "changed" | "missing" | "unverifiable"; actualSha256?: Sha256Digest; reason?: string }`
- Constants & runner grammar (`RUNNER_SPECS`):
  - `MAX_SCRIPT_BYTES = 10 * 1024 * 1024`
  - Explicit option grammar per runner: no unlisted flags, no unallowed flag bundling, no `=value` flags, `--` ends runner options (only after required subcommand), runner flags stop at first positional operand, and `runnerFlags` are pinned verbatim on `ScriptEntry`:
    - `sh`, `bash`, `dash`, `zsh`: safe single flags `["-e", "-u", "-x"]` plus exact two-word pair `["-o", "pipefail"]`; operand MUST contain `/` or start with `~/` (prevents `$PATH` lookup); `⊥` `-c`, `-s`, `--rcfile`, `--init-file`, `-l`, `--login`, `-i`, unlisted flags.
    - `python`, `python3`, `python3.<n>`: safe single flags `["-u", "-B", "-E", "-I", "-s", "-S", "-O"]`; operand must be explicit local file path (not `-`); `⊥` `-c`, `-m`, `-W`, `-X`, unlisted flags.
    - `node`: safe single flags `["--no-warnings"]`; operand must be explicit local file path (not `-`); `⊥` `-e`, `--eval`, `-p`, `--print`, `-r`, `--require`, `--import`, `--loader`, `--experimental-loader`, `--env-file`, unlisted flags.
    - `bun`: optional subcommand `"run"` ONLY when operand contains `/` or starts with `~/` and ends in `\.(?:[mc]?[jt]s|tsx)$`; without `"run"`, operand MUST contain `/` or start with `~/` and end in `\.(?:[mc]?[jt]s|tsx)$` (never a `package.json` script name); `⊥` `-e`, `--eval`, `-p`, `--print`, `-r`, `--preload`, `--env-file`, `x`, `install`, `add`, `test`, unlisted flags.
    - `tsx`, `ts-node`: no pre-script flags; operand must be local file path (not `-`).
    - `deno`: required subcommand `"run"`, safe flags `["-q", "--quiet"]`; operand must be local file path (not `-` and not URL `scheme://`); `⊥` `eval`, `repl`, `--config`, `--import-map`, `--allow-all`, `-A`, unlisted flags.
    - `perl`: safe single flags `["-w", "-T"]`; operand must be local file path (not `-`); `⊥` `-e`, `-E`, `-M`, `-m`, `-I`, `-i`, `-p`, `-n`.
    - `ruby`: safe single flags `["-w"]`; operand must be local file path (not `-`); `⊥` `-e`, `-r`, `-I`, `-i`, `-p`, `-n`.
    - `php`: no pre-script flags; operand must be local file path (not `-`); `⊥` `-r`, `-R`, `-B`, `-E`, `-F`, `-d`, `-c`.
    - `uv`: required subcommand `"run"`, optional `"--script"` flag; operand MUST contain `/` or start with `~/` (prevents running PATH/project entrypoints); `⊥` `--with`, `--from`, `-c`, unlisted flags.
  - Direct execution (`runner: null`): `argv0` MUST contain `/` or start with `~/`, not in `PROGRAM_DIRS`, no `..` path segment; fd check MUST confirm executable bit `(mode & 0o111) !== 0` and an exact `#!` shebang on line 1 (≤ 256 bytes, no NUL bytes) matching ONLY one of two forms:
    - Form A (`env`): `#!/usr/bin/env <runner>` or `#!/bin/env <runner>`, exactly 2 whitespace-separated tokens where `<runner>` is in `RUNNER_SPECS` (no `-S`, no `VAR=val`, no flags, no extra operands).
    - Form B (direct interpreter): `#!<prog> [flag]` where `<prog>` is `${dir}/${runner}` for `dir ∈ PROGRAM_DIRS` and `runner ∈ RUNNER_SPECS`, with 0 or 1 optional argument that MUST belong to that runner's safe single-flag allowlist (`⊥` alternate script path operands like `#!/bin/bash /repo/payload.sh`, `⊥` `-c`/`-e`/`-m`/`-r`/unlisted flags).
- Environment policy (`scriptEnvSafe(c: SimpleCommand): boolean`):
  - Every entry in BOTH `c.assigns` AND `c.envSet` MUST satisfy `envDisplayOnly(a)` (only `ENV_DISPLAY` and `QUIET_PAGER`, no dynamic values). Fails closed on `PYTHONPATH`, `NODE_PATH`, `PERL5LIB`, `RUBYLIB`, `PHPRC`, `BUN_*`, `DENO_*`, `UV_*`, `VIRTUAL_ENV`, `CONDA_*`, and any non-display assignment/export.
- Path canonicalization & hashing:
  - Reject any raw script path operand (or direct `argv0`) containing a `..` segment before lexical normalization.
  - Compute `invocationPath` by joining raw operand against `physical(c.cwd)` (or expanding `~`) WITHOUT dereferencing a symlink at the final basename; compute canonical `realPath = physical(invocationPath)` (may be `null` on broken/unreadable symlink; uses `fs.realpathSync.native` so APFS case aliases normalize canonically). Persist `invocationPath` whenever it differs from `realPath` (root-relative in project scope when inside `env.root`), so retargeting or breaking a symlink matches the stored pin by `invocationPath` and returns `status: "unverifiable"` rather than falling back to `Rule`/Jev.
  - `hashScript(realPath: string, opts?: { requireExecutableShebang?: boolean }): { ok: true; sha256: Sha256Digest; bytes: number } | { ok: false; reason: string }`: opens single fd with `O_RDONLY | O_NONBLOCK | O_NOFOLLOW` (prevents blocking on FIFOs and final-component symlink swaps), calls `fstatSync(fd)` BEFORE reading bytes, rejects non-regular files (`!st.isFile()`), `st.nlink !== 1`, or `st.size > MAX_SCRIPT_BYTES`, re-verifies canonical path, validates executable bit + Form A/B shebang when `requireExecutableShebang === true`, computes SHA-256 from fd bytes, and closes fd in `finally`.
- Functions:
  - `extractScript(c: SimpleCommand, env: Env): ScriptTarget | undefined`
  - `scriptPathPolicy(realPath: string, scope: ScriptScope, env: Env): { ok: true } | { ok: false; reason: string }`: checks policy only (no guard/secret/protected/scratch path, and for `project` scope requires `realPath` strictly within `physical(env.root)`).
  - `scriptEligibility(realPath: string, scope: ScriptScope, env: Env, opts?: { requireExecutableShebang?: boolean }): { ok: true; sha256: Sha256Digest; bytes: number } | { ok: false; reason: string }`: combines `scriptPathPolicy` + `hashScript`.
  - `scriptContains(shown: ScriptCandidate, candidate: ScriptCandidate): boolean`: structural S2 check (same `path`, `invocationPath`, `runner`, `runnerFlags`, `sha256`; `candidate.allowArgs` → `shown.allowArgs`; `!shown.allowArgs` → exact `exactArgs` match; `candidate.net` → `shown.net`; `shown.pathGlob` → `candidate.pathGlob` contained via `globContains`).
  - `matchScript(s: Subject, entries: readonly ScriptEntry[], env: Env, opts?: { parsed?: ParseResult; groupIndex?: number; allGroups?: readonly SimpleCommand[][]; pendingMutations?: ReadonlyMap<string, PendingMutation>; detachedWriterTainted?: boolean }): ScriptMatch`: enforces multi-scope precedence (`session > project > global > config`), intra-scope duplicate `conflict` fail-closed (`"unverifiable"`), symlink retargeting check (`invocationPath` matched with different/null `realPath` → `"unverifiable"`), whole-call/pipeline/loop/detached/cross-call invalidation, `runnerFlags` equality, observable safety checks, and fresh nonblocking fd hash.
  - `prepareScriptSave(scope: ScriptScope, candidate: ScriptCandidate, c0: Subject, env: Env): { entry?: ScriptEntry; reason?: string; warnings: string[] }`
  - `parseScriptEntry(raw: unknown, scope: ScriptScope, env: Env, source?: "config"): { entry?: ScriptEntry; warnings: string[] }`: validates schema + `scriptPathPolicy` (rebasing project root-relative `path`, optional `invocationPath`, and `pathGlob` against `physical(env.root)`); retains valid pins whose disk file is currently missing/unavailable so recreating the file with different bytes still triggers `"changed"`.
  - `inspectScriptEntry(entry: ScriptEntry, env: Env): ScriptDiskStatus`
  - `shortHash(sha256: Sha256Digest): string` (`"sha256:<first 8 hex>"`) and `describeScript(entry: ScriptEntry, env: Env): string`

### `I.store` (`pi-guard/src/store.ts`)

- Extend `GuardConfig`: `suggestScripts?: boolean` (default `true`), `scripts?: unknown[]` (accepted in `readConfig` allowed-keys list).
- Extend `RuleStore`:
  - Fields: `sessionScripts: ScriptEntry[]`, `projectScripts: ScriptEntry[]`, `globalScripts: ScriptEntry[]`, `configScripts: ScriptEntry[]`.
  - `load()`: reads `scripts` from `globalFile`, `configFile`, and (when `trusted()`) `projectFile` via `parseScriptEntry`; drops malformed/policy-violating entries with warnings, retains valid pins whose file is currently missing/unavailable (`V7`); detects duplicate entries for the same `(path, runner)` or `(invocationPath, runner)` within one scope, emits a warning, and marks that identity `conflict: true` (fail closed to `"unverifiable"` until replaced/removed).
  - `persist(scope)`: persists `"scripts"` array in `projectFile` (storing `path` and optional `invocationPath` as root-relative POSIX paths without `pathGlob` duplication, reconstructed on load) and `globalFile` (storing canonical absolute `path` and optional `invocationPath` alongside `"rules"` and `"box"`).
  - `allScripts(): ScriptEntry[]`: `[...sessionScripts, ...(trusted() ? projectScripts : []), ...globalScripts, ...configScripts]`.
  - `shadowingScopes(scope: ScriptScope, target: { path: string; invocationPath?: string; runner: string | null }): ScriptScope[]`: returns higher-precedence mutable scopes (`session` for `project`; `session`/`project` for `global`) currently holding a pin for the same target.
  - `saveScript(scope: ScriptScope, candidate: ScriptCandidate, shown: ScriptCandidate, c0: Subject, approved: string): { ok: boolean; kind?: "integrity" | "persist" | "policy"; saved?: ScriptEntry; replaced?: Sha256Digest; clearedShadows?: ScriptScope[]; reason?: string; warnings: string[] }`: re-hashes and checks S1 + structural S2 (`scriptContains`) + S4; classifies mismatch/missing/ineligible as `kind: "integrity"`, disk write error as `kind: "persist"`, untrusted project as `kind: "policy"`; replaces any existing or conflicted entry for the same target in `scope`, and clears stale shadowing pins for the same target in higher-precedence mutable scopes (persisting touched scopes so saving to `project`/`global` cannot be shadowed by an older `session` pin).
  - `removeScript(entry: ScriptEntry): { ok: boolean; reason?: string }`: refuses `source === "config"`, removes & persists.
  - `removeScriptsByPath(targetPath: string): { removed: number; configSkipped: number }`: removes non-config entries matching canonical `realPath`, `invocationPath`, or normalized `targetPath` across scopes.
  - `recordScriptHits(entries: readonly ScriptEntry[], now?: Date): void`: increments `hits`, updates `lastUsed`, persists touched non-config scopes.

### `I.parse` (`pi-guard/src/parse.ts`)

- Standard shell check for nested expansion (`parse.ts:745`): expand `NESTED_SHELLS` `-c` ONLY when `first` (`argv0`) is a standard shell (`!first.includes("/") || PROGRAM_DIRS.some(d => first === `${d}/${program}`)`); non-standard executables such as `./bash -c '...'` stay unexpanded as their own `SimpleCommand` subject so the actual executable cannot be hidden.
- Extend `ParseResult`: optional `inlineShell?: boolean`, set `true` whenever a standard nested shell expands a `-c` script in `Walker.simple()` (`parse.ts:745`).
- Option-boundary helper (`shellPreScriptArgs`): parse shell options before the first positional script operand or `--` (handling `-o <opt>` two-word options):
  - In `parse.ts:778`: mark `${program} -c` unknown ONLY when a `-c` flag appears in pre-script options (before `--` and before the script operand), so `bash ./task.sh -c report` and `bash -o pipefail ./task.sh -c report` parse cleanly with `ok: true`.
  - In `readsScriptFromStdin(c: SimpleCommand)` (`parse.ts:1221`): treat `-s` as stdin-script mode ONLY when `SHELLS.has(c.program)` and `-s` appears in pre-script options before `--` and before the first positional operand (never for `python`/`python3` and never after a script operand).

### `I.suggest` (`pi-guard/src/suggest.ts`)

- `COOLDOWN_INLINE_PROMPTS = 3`
- `SCRIPT_GUIDELINE: string`: concise one-bullet guideline for `event.systemPromptOptions.promptGuidelines` advising the agent to save non-trivial reusable inline code (`python -c`, `node -e`, `bun -e`, `bash -c`, heredocs) to a standalone project script file and run that file so `pi-guard` can allowlist it by SHA-256 checksum and re-ask only if the file changes.
- `isInlineCodeCall(prep: Prepared, env: Env): boolean`: `true` when bash call has:
  1. any interpreter inline-code tag (`python -c`, `node -e/--eval/-p/--print`, `bun -e/--eval`, `perl -e/-E`, `ruby -e`, `php -r`, `deno eval`, excluding `git -c`), OR
  2. an interpreter fed code via heredoc/here-string/stdin (`readsScriptFromStdin` or `parsed.unknown` naming `heredoc or stdin into` / `reading script from stdin` / ` -c`), OR
  3. `parsed.inlineShell === true` AND at least one inner command is NOT `onlySetsDir` and NOT `readonly` (excludes trivial read-only wrappers like `bash -c 'ls'`).
  Returns `false` for non-bash calls, pure read-only commands, and script-file invocations.
- `inlineBlockHint(): string`: single-line actionable tip appended to non-hard-deny block reasons.
- `inlineResultTip(): string`: single-line `[pi-guard tip]` note appended to `tool_result` content after asked inline-code runs.
- `SuggestionTracker`: session-scoped counter (`askedCount = 0`); `recordAskedInline(): boolean` increments `askedCount` and returns `(askedCount - 1) % COOLDOWN_INLINE_PROMPTS === 0` (hints on 1st, 4th, 7th asked inline-code call); `reset(): void` zeros `askedCount` on `session_start`.

### `I.decide` (`pi-guard/src/decide.ts`, `pi-guard/src/gate.ts`, `pi-guard/src/provenance.ts`, `pi-guard/src/box/boxable.ts`, `pi-guard/src/log.ts`)

- `Stage`: add `"script-allow"` and `"script-changed"`.
- `DecideDeps`: add optional `scripts?: readonly ScriptEntry[]`, `pendingMutations?: ReadonlyMap<string, PendingMutation>`, `activeScripts?: ReadonlySet<string>` (paths of in-flight script-allowed calls), and `detachedWriterTainted?: boolean`.
- `Decision`: add optional:
  - `matchedScripts?: ScriptEntry[]`
  - `scriptMatches?: ScriptMatch[]` (aligned 1:1 with `subjects` for `offers.ts` and `ui.ts`)
  - `scriptChange?: { path: string; runner: string | null; scope: ScriptScope | "config"; expected: Sha256Digest; actual?: Sha256Digest; status: "changed" | "unverifiable"; reason: string }`
  - `inlineCode?: boolean`
- `decidePaused()` (`decide.ts:172`): accepts optional `scripts`, `pendingMutations`, `activeScripts`, and `detachedWriterTainted`; returns `undefined` (routing to normal pipeline + card) if any bash subject yields `matchScript().status` `"changed"` or `"unverifiable"`, OR if a mutating `edit`/`write`/non-readonly `bash` call races an in-flight script in `activeScripts`.
- `provenance.ts`: export helper or extend `traceableArgs(s, env, opts?: { scriptArgs?: readonly string[] })` so when a script call uses `allowArgs: true`, ALL tokens in `scriptArgs` (including option values after `=` and values following short/long flags) are checked via `monitor.cameFrom()`.
- `analyse()` precedence:
  1. `not-gated` → `unresolved` → `hard-deny` → saved `deny` rule → `monitor` (`SPEC-decidable.md` `B23`) → saved `ask` rule (`forceAsk`) → `provenance` (including script args for `allowArgs` matches).
  2. Reverse-batch race check: if `deps.activeScripts?.size` is non-zero AND the call is an `edit`/`write` targeting any path in `activeScripts` (or an ancestor directory) OR a non-readonly `bash` call → immediate `final` `{ decision: "ask", stage: "script-changed", forcedAsk: true, envelope: false, reason: "a checksum-approved script is still in flight; concurrent mutation could race it" }`.
  3. Per-subject `matchScript(s, deps.scripts ?? [], own, { parsed, groupIndex, allGroups, pendingMutations: deps.pendingMutations, detachedWriterTainted: deps.detachedWriterTainted })`:
     - Any `"changed"` or `"unverifiable"` (with a matched pin) → immediate `final` decision `{ decision: "ask", stage: "script-changed", forcedAsk: true, envelope: false, scriptChange, scriptMatches, ... }` (never consults Jev, never boxed, overrides any broad `Rule`).
     - `"allow"` → marks subject covered by script entry (recorded in `matchedScripts`); if all subjects covered and `!forceAsk` and `matchedScripts.length > 0` → `final` `{ decision: "allow", stage: "script-allow", matchedScripts, scriptMatches, ... }`.
  4. Set `inlineCode: isInlineCodeCall(prep, own)` on returned decisions (when `prep.parsed` exists).
- `boxable.ts`: add `"script-changed"` to `NEVER_BOXED`; `"script-allow"` inherits `followsBox` / `cardedAfterBox` behavior via `d.decision === "allow"`.
- `log.ts`: `LogEntry.stage` accepts `"script-allow"` and `"script-changed"` (`v: 1` unchanged).

### `I.offers` & `I.ui` (`pi-guard/src/offers.ts`, `pi-guard/src/ui.ts`, `pi-guard/src/log.ts`)

- `offers.ts`:
  - `What`: `"exact" | "args" | "wider" | "trust" | "script-exact" | "script-args"`; update `WHATS` accordingly.
  - `ScriptOffer`: `{ where: Where; what: "script-exact" | "script-args"; entries: ScriptCandidate[]; targets: Subject[] }`.
  - `OfferPlan`: add optional `scriptOptions?: ScriptOffer[]` and `scriptTarget?: { path: string; runner: string | null; sha256: Sha256Digest }`.
  - `planOffers(subjects, parsed, rules, outer, trusted, opts?: { scripts?: readonly ScriptEntry[]; scriptMatches?: readonly ScriptMatch[]; pendingMutations?: ReadonlyMap<string, PendingMutation> })`:
    - Retain any subject with `scriptMatch.status === "changed"` in `uncovered` even if an existing `Rule` covers it.
    - If any uncovered subject has `scriptMatch.status === "unverifiable"` → return Allow once (`options: []`, `scriptOptions: []`, reason from match).
    - Recognize eligible script targets among `uncovered` via `extractScript()`.
    - NEVER emit unpinned interpreter `Rule` offers for a recognized script target.
    - If all uncovered subjects are eligible script targets → populate `scriptOptions` for (`project` when `trusted` and in-project, `global`, `session`) × (`script-exact`, `script-args`), validated via `prepareScriptSave()`.
    - If uncovered mixes script targets and non-script subjects → return Allow once with clear reason ("includes a script and another command; approve once or run separately to allowlist the script").
  - `defaultWhat(plan, where)`: when `scriptOptions` exist for `where`, default to `"script-exact"` (never `"script-args"` by default).
  - `scriptExamples(target, entry, env)`: preview lines showing exact/args coverage and `"still asks: if <path> changes"`.
- `ui.ts` & `log.ts`:
  - `AskResult`: add `{ kind: "save-script"; where: Where; what: "script-exact" | "script-args" }`.
  - `log.ts` `userChoice(r)`: map `r.kind === "save-script"` to `r.where` (keeps `UserChoice` typechecking cleanly in `T5`).
  - `AskInput` / `AskModel`: carry `scriptChange` and `scriptTarget`; show `[script changed]` warning chip and expected→actual short hash line when `d.stage === "script-changed"`; show `script <path> (sha256:<8>)` in effects; `Option` carries `kind: "rule" | "script"`; Remember step previews `allow script <desc> [sha256:<8>]` + `still asks: if <path> changes` (plus `replaces sha256:<old8> -> sha256:<new8>` when updating, `(also clears shadowing <scope> pin)` when `shadowingScopes` is non-empty, and explicit note on `script-args` that the script body controls how arguments are used).
  - `AskState`: handle both `kind: "rule"` and `kind: "script"` options cleanly in `wheres()`, `whats()`, `sessionWhat()`, `selected()`, and `handle()` (emitting `{ kind: "save-script", where, what }` for script options).
  - `allowTag()`: `"script · <scope>"` for `stage === "script-allow"`, `"you · script · <scope>"` when saved from ask card.
  - `RulesAction`: add `{ kind: "scripts" }`; `RulesState`: `scriptCount = 0`, key `x` opens Scripts picker (parallel to `f` Trusted folders) listing `[scope] <runner> <path> [sha256:<8>] (<ok|CHANGED|missing|unverifiable>)` with revoke confirm.

### `I.guard` (`pi-guard/extensions/guard.ts`)

- Session state:
  - `pendingMutations = new Map<string, PendingMutation>()` (keyed by `toolCallId`, reset on `session_start`, cleaned on `tool_result` and `tool_execution_end`).
  - `activeScriptRuns = new Map<string, Set<string>>()` (keyed by `toolCallId`, holding canonical `path` + optional `invocationPath` of in-flight script-allowed calls; reset on `session_start`, cleaned on `tool_result` and `tool_execution_end`).
  - `detachedWriterTainted = false` (set `true` when any allowed non-readonly `bash` call has `parsed.detached === true`, disabling automatic script approval for the rest of the session because child lifetime is unknown; reset on `session_start`).
  - `askedInline = new Set<string>()` (keyed by `toolCallId`, reset on `session_start`, cleaned on `tool_result` and `tool_execution_end`).
  - `suggester = new SuggestionTracker()` (reset on `session_start`).
- Hooks:
  - `before_agent_start`: when `!paused` and `st.settings.suggestScripts !== false`, push `SCRIPT_GUIDELINE` to `event.systemPromptOptions.promptGuidelines`.
  - `tool_call`:
    - Pass `scripts: st.allScripts()`, `pendingMutations`, `activeScripts` (union of `activeScriptRuns.values()`), and `detachedWriterTainted` to `decidePaused()`, `decide()`, and `testCommand()`.
    - On allowed calls: add `{ kind: "file", path: canonicalPath }` for `edit`/`write`, or `{ kind: "bash" }` for non-readonly `bash`, to `pendingMutations.set(event.toolCallId, ...)`; if allowed non-readonly `bash` has `d.parsed?.detached === true`, set `detachedWriterTainted = true`; if `d.stage === "script-allow"` (or approved via `save-script`), record its script paths in `activeScriptRuns.set(event.toolCallId, ...)`.
    - On `d.matchedScripts?.length`, call `st.recordScriptHits(d.matchedScripts)`.
    - Pass `scripts: st.allScripts()`, `scriptMatches: d.scriptMatches`, `pendingMutations`, `detachedWriterTainted` into `planOffers()` inside `ask()`; update RPC `selectFallback` to expose `scriptOptions` (emitting `{ kind: "save-script", where, what }`).
    - On `AskResult` `kind === "save-script"`: atomically validate all script targets in the chosen `ScriptOffer` via `prepareScriptSave` + fresh `hashScript`; on any `kind === "integrity"` failure (bytes/identity changed while card was open) → **BLOCK** the call and notify user (never allow once); on `kind === "persist"` failure → warn and allow once; on success → call `st.saveScript(...)` for each target (clearing higher mutable shadowing pins if any) and allow.
    - On non-hard-deny block when `!paused` and `st.settings.suggestScripts !== false` and `isInlineCodeCall(originalPrep, e)` → append `inlineBlockHint()` to block `reason`.
    - When an inline-code bash call (`d.inlineCode === true`, computed from pre-boxed original command) ran after ask-card approval → `askedInline.add(event.toolCallId)`.
  - `tool_result`:
    - Delete `event.toolCallId` from `pendingMutations` and `activeScriptRuns` (never clears `detachedWriterTainted`).
    - Run `finishBox(...)` first when boxed, producing `baseContent = res.content ?? event.content`.
    - If `askedInline.delete(event.toolCallId)` and `!paused` and `st.settings.suggestScripts !== false` and `suggester.recordAskedInline()`, append `inlineResultTip()` text block to `baseContent` and return `{ content: updatedContent, ...(event.structuredContent !== undefined ? { structuredContent: event.structuredContent } : {}) }`.
  - `tool_execution_end`: delete `event.toolCallId` from `pendingMutations`, `activeScriptRuns`, and `askedInline`.
  - `session_start`: reset `pendingMutations`, `activeScriptRuns`, `detachedWriterTainted = false`, `askedInline`, and `suggester`.
- Slash commands (`/guard` & `/pi-guard`):
  - `/guard scripts`: print all saved script entries with scope, runner, path, short `sha256`, args mode, hit count, and live disk status (`ok` / `changed` / `missing` / `unverifiable`).
  - `/guard untrust-script <path>`: resolve `<path>`, call `st.removeScriptsByPath(...)`, notify count removed (and warn if matching config entry must be edited in `CONFIG_FILE`).
  - `/guard list`: include saved scripts summary alongside rules and trusted folders.
  - Update command description text to include `scripts` and `untrust-script <path>`.

## §V

- `V1`: `∀` script allow match (`I.scripts.matchScript`) ! `sha256` of current file bytes (single-fd nonblocking `O_RDONLY | O_NONBLOCK | O_NOFOLLOW` + `fstat` before read) `=` `entry.sha256` AND symlink `invocationPath` still resolves to `entry.path`; any byte change → `status: "changed"` and any symlink retarget/broken target/FIFO → `status: "unverifiable"` → `decision: "ask"`, `stage: "script-changed"`, `forcedAsk: true`, `envelope: false`, `⊥` Jev allow, `⊥` OS sandbox bypass, `⊥` `/guard off` bypass (`decidePaused` returns `undefined`).
- `V2`: `∀` `I.scripts.extractScript` match ! invocation is unambiguous direct executable with exact Form A/B `#!` shebang (has `/` or `~/`, not in `PROGRAM_DIRS`, no `..`, `⊥` alternate script operand in shebang) OR `standardProgram(c)` in `RUNNER_SPECS` matching its exact option/path grammar with pinned `runnerFlags`; nested shell `-c` expansion in `I.parse` runs ONLY for standard shell `argv0` (`⊥` hiding `./bash`), and shell `-c`/`-s` detection respects pre-script option boundaries (`--`, `-o <opt>`); `⊥` dynamic argv0/path, `⊥` `..` segment in raw script operand, `⊥` unlisted/code-loading runner flags, `⊥` wrappers (`c.via.length > 0`), `⊥` non-display env assignments/exports (`!scriptEnvSafe(c)` in `assigns` or `envSet`).
- `V3`: `∀` script allow match ! `s.host === undefined`, `!c.dynamic`, `⊥` unresolved `readTargets`, `⊥` observable `privileged`/`secret-read`/`runs-written`/`onceOnly`/`codeBearingWrite`/`protectedWrite`, observable `net` requires `entry.net === true`; `entry.pathGlob` confines `cwd` and observable touched paths; `entry.runnerFlags` equals invocation `runnerFlags`; `!entry.allowArgs` requires exact `scriptArgs` equality with `entry.exactArgs`.
- `V4`: `∀` compound bash call, pipeline, loop, detached background writer, or concurrent tool batch (in either batch order) ! if `parsed.detached === true`, OR `detachedWriterTainted === true`, OR `c.mayRepeat === true`, OR any earlier command group OR any sibling command group in the same pipeline is neither `onlySetsDir` nor `readonly`, OR `pendingMutations` holds any active `bash` mutation or any `file` mutation targeting `realPath` or an ancestor directory → `matchScript` returns `status: "unverifiable"`; AND if any `edit`/`write` (targeting a path/ancestor in `activeScripts`) or non-readonly `bash` arrives while `activeScripts.size > 0` → `stage: "script-changed"`, `decision: "ask"`, `⊥` auto-allow.
- `V5`: `∀` `ScriptEntry` saved ! `realPath` is existing regular file (`isFile()`, opened nonblocking with `O_NOFOLLOW` so FIFOs never hang preflight), `nlink === 1`, `size ≤ MAX_SCRIPT_BYTES`, `⊥` `isGuardPath`, `⊥` `isSecretPath`, `⊥` `protectedWrite`, `⊥` `underScratch`, `sha256` matches `/^sha256:[0-9a-f]{64}$/`; if bytes/identity change while ask card is open → post-approval check blocks the call (`⊥` silent allow-once).
- `V6`: `∀` `project`-scoped `ScriptEntry` ! loaded and saved ONLY when `trusted() === true`, `realPath` strictly within `physical(env.root)` (`⊥` `..` traversal), `pathGlob === "${physical(env.root)}/**"`, persisted on disk with root-relative POSIX `path` (and optional `invocationPath`) and rebased against `physical(env.root)` on load.
- `V7`: `∀` `I.store` load of `scripts` (project/global/config) ! lenient parse drops malformed or policy-violating entries with warnings without throwing/corrupting `rules`/`box`, marks intra-scope duplicate identities `conflict: true` (failing closed to `"unverifiable"`), AND retains valid pins whose file is currently missing/unreadable/hard-linked/FIFO so recreating the file with altered bytes still triggers `"changed"` rather than falling back to `Rule`/Jev.
- `V8`: Pipeline precedence (`I.decide`) ! `hard-deny` > saved `deny` rules > `monitor` > saved `ask` rules (`SPEC-decidable.md` `B23`) > `provenance` > reverse-batch `activeScripts` race check > `script-changed`/`script-allow` (multi-scope precedence `session > project > global > config`) > saved `allow` rules / `builtin` > `Jev` > `ask`; `∀` script call covered by `allowArgs: true` ! all `scriptArgs` tokens (including option values) are checked by `provenance`.
- `V9`: `∀` `I.store.saveScript` ! enforces S1 (covers `c0` with exact approved `sha256`), structural S2 (`scriptContains(shown, candidate)`), S4 (deny/ask keep precedence); saving in `scope` replaces any prior/conflicted entry in `scope` AND clears stale shadowing pins for the same target in higher-precedence mutable scopes (`session`/`project`) so lower-scope updates take effect immediately.
- `V10`: Sandbox interaction (`I.decide`) ! `"script-allow"` follows `followsBox` / `cardedAfterBox` when `box.tainted === true`; `"script-changed"` is in `NEVER_BOXED` so `boxable()` always returns `{ ok: false, why: "stage" }`.
- `V11`: `∀` `before_agent_start` (`I.guard`) when `!paused` and `settings.suggestScripts !== false` ! `event.systemPromptOptions.promptGuidelines` includes `SCRIPT_GUIDELINE`; omitted when `paused` or `suggestScripts === false`.
- `V12`: `∀` non-hard-deny block of an inline-code call (`I.suggest.isInlineCodeCall === true`) when `!paused` and `settings.suggestScripts !== false` ! block `reason` includes `inlineBlockHint()`; `∀` `hard-deny` block or `paused` mode ! `⊥` script suggestion appended.
- `V13`: `∀` `tool_result` of an asked inline-code `bash` call (classified from pre-boxed original command) when `!paused` and `settings.suggestScripts !== false` ! appends `inlineResultTip()` after `finishBox` composition on `SuggestionTracker` cooldown `(askedCount - 1) % 3 === 0` AND preserves `event.structuredContent` verbatim when modifying `content`; `⊥` tip on read-only or rule-covered calls.
- `V14`: Closed rule language preservation ! `pi-guard/src/rules.ts` `Rule` schema and `matches`/`contains`/`overlaps`/`conflicts` (and `pi-guard/proofs/*.dfy`) remain unmodified; `test/rules.test.ts`, `test/props.test.ts`, `test/z3.test.ts` pass without regression (plus `test/dafny.test.ts` when Dafny 4.11 or compiled `test/dafny/build/model.cjs` is present).
- `V15`: Ask card & offers (`I.offers`, `I.ui`) ! eligible script calls offer checksum-pinned `script-exact` (default) and `script-args` (`sha256:<8>` shown) and NEVER offer unpinned interpreter `Rule`s for recognized script targets; `"changed"` retains the target in `uncovered` even if a broad `Rule` matches and shows `[script changed]` chip + expected/actual short hash; mixed script+non-script calls and `"unverifiable"` targets offer Allow once / Deny only.
- `V16`: Management & authority (`I.guard`, `I.ui`) ! `/guard scripts`, `/guard untrust-script <path>`, RPC `selectFallback`, and TUI `x` Scripts show live disk status (`ok`/`changed`/`missing`/`unverifiable`) and revoke non-config entries while refusing mutation of `source: "config"` entries; `pi-guard` registers `⊥` LLM-callable tool that mutates script allowlists.

## §T

Order (scripts → store → parse/suggest → pipeline → offers/ui/log → wiring → docs/full-gate): T1, T2, T3, T4, T5, T6, T7

| id | status | task | cites |
|---|---|---|---|
| T1 | x | Create `pi-guard/src/scripts.ts` (`ScriptEntry` with `invocationPath` & `conflict`, `RUNNER_SPECS`, `scriptEnvSafe`, Form A/B shebang+exec check, nonblocking `O_NOFOLLOW` `hashScript`, `..`-free canonicalization, `extractScript`, `scriptPathPolicy`, `scriptEligibility`, `scriptContains`, `matchScript` with multi-scope precedence, symlink retargeting & pipeline/loop/detached/cross-call invalidation, `prepareScriptSave`, `parseScriptEntry`, `inspectScriptEntry`) + unit tests `pi-guard/test/scripts.test.ts` | V1,V2,V3,V4,V5,V6,V7,V9,I.scripts |
| T2 | x | Extend `pi-guard/src/store.ts` (`RuleStore` script scopes, `suggestScripts` config, root-relative project rebasing, lenient load retaining missing/unavailable pins & marking intra-scope duplicates `conflict: true`, `shadowingScopes`, `saveScript` clearing higher mutable shadows & integrity/persist error kinds, `removeScript`, `removeScriptsByPath`, `recordScriptHits`) + tests in `pi-guard/test/store.test.ts` | V5,V6,V7,V9,I.store |
| T3 | x | Update `pi-guard/src/parse.ts` (standard-shell guard on nested `-c` expansion, `ParseResult.inlineShell`, option-boundary shell `-c` and `-s` detection respecting `-o <opt>` and `--`) and create `pi-guard/src/suggest.ts` (`SCRIPT_GUIDELINE`, `isInlineCodeCall`, `inlineBlockHint`, `inlineResultTip`, `SuggestionTracker`) + tests in `pi-guard/test/parse.test.ts` and `pi-guard/test/suggest.test.ts` | V2,V11,V12,V13,I.parse,I.suggest |
| T4 | x | Wire script checksum matching into `pi-guard/src/decide.ts`, `pi-guard/src/gate.ts`, `pi-guard/src/provenance.ts`, `pi-guard/src/box/boxable.ts`, `pi-guard/src/log.ts` (`script-allow` / `script-changed` stages, reverse-batch `activeScripts` check, `detachedWriterTainted`, `decidePaused` changed-pin check, provenance on all `allowArgs` tokens, `NEVER_BOXED`) + tests `pi-guard/test/decide-scripts.test.ts` | V1,V2,V3,V4,V8,V10,V14,I.decide |
| T5 | x | Extend `pi-guard/src/offers.ts`, `pi-guard/src/ui.ts`, and `pi-guard/src/log.ts` (`planOffers` retaining changed scripts & blocking unpinned interpreter offers, default `script-exact`, mixed-call Allow-once, `[script changed]` card + shadow-clearing update preview, `AskState`/`AskResult` `save-script` + `userChoice` update, `allowTag`, TUI `x` Scripts manager) + tests in `pi-guard/test/offers.test.ts` and `pi-guard/test/ui.test.ts` | V1,V3,V9,V15,I.offers,I.ui |
| T6 | x | Wire `pi-guard/extensions/guard.ts` (`before_agent_start` guideline, `pendingMutations`, `activeScriptRuns`, sticky `detachedWriterTainted`, atomic post-approval integrity re-verify blocking on mid-card tamper, RPC `selectFallback` script options, inline-code block/result tips composed after `finishBox` preserving `structuredContent`, `/guard scripts`, `/guard untrust-script <path>`, `x` Scripts flow) + integration tests (both tool-batch orders) in `pi-guard/test/extension.test.ts` | V4,V5,V10,V11,V12,V13,V15,V16,I.guard |
| T7 | x | Update `pi-guard/README.md` (checksum-pinned scripts, reusable-script suggestion, `/guard scripts` & `untrust-script`, config, Known Limits covering script-body authority, TOCTOU, imports, and inherited env) and run full verification (`bunx tsc --noEmit && bun test test`) | V14,V16,I.guard |

## §B

| id | date | cause | fix |
|---|---|---|---|
| B1 | 2026-12-13 | `test/dafny.test.ts` failed in `T7` because `pi-guard/.gitignore` excludes `test/dafny/build/model.cjs` and external Dafny 4.11 binary is absent on host | Updated `§C` and `V14`: document Dafny 4.11 prerequisite for `test/dafny.test.ts`; verify all 44 non-Dafny test files (`--path-ignore-patterns=test/dafny.test.ts`, incl. `rules`/`props`/`z3`) + empty `git diff` on `src/rules.ts` and `proofs/` |
| B2 | 2026-12-13 | `V4` pipeline sibling scan in `src/scripts.ts` (duplicated in `src/offers.ts`) stopped at first non-`piped` group, missing concurrent writers on compound left-hand pipeline stages (`{ bash ./ok.sh; ls; } \| tee ./ok.sh`) | Track pipeline membership via `SimpleCommand.pipeId` in `src/parse.ts`; check all sibling groups sharing `pipeId` in shared `scriptCallInvalidReason()` exported from `src/scripts.ts` (deduplicated from `src/offers.ts`) + regression tests |
| B3 | 2026-12-13 | `scriptInProject()` in `src/offers.ts` omitted `readTargets(c)` (and checked `within()` before `physical()`), attaching project `pathGlob` to `session` script offers on out-of-project input redirects (`< /dev/null`) and dropping valid `session` offers via S1 | Include `readTargets(c)` and canonical `physical()` check in `scriptInProject()` so `session` offers omit `pathGlob` when any touched/read target is outside project root + regression tests |
| B4 | 2026-12-13 | `resolveInvocationPath()` in `src/scripts.ts` expanded `~/` again after `Walker.word()` already expanded unquoted tildes, hashing `$HOME/...` while the runner opened `./~/...` for quoted `'~/...'` | Treat parsed argv operands verbatim in `resolveInvocationPath()` (no second tilde expansion) + regression test |
| B5 | 2026-12-13 | `scriptCallInvalidReason()` / `checkV3CallSafety()` allowed output redirects targeting the verified script itself (or a symlink to it), letting bash truncate it before execution | Compare resolved write-redirect targets against verified script paths in `scriptCallInvalidReason()` and `checkV3CallSafety()` + regression test |
| B6 | 2026-12-13 | Trailing bare `wait` cleared `parsed.detached`, letting a background pinned script overlap a later covered writer (`bash ./ok.sh & write; wait`) | Track `SimpleCommand.background` / `ParseResult.hasBackground` in `src/parse.ts` and invalidate script calls overlapping non-passive non-`wait` commands + regression test |
| B7 | 2026-12-13 | `checkV3CallSafety()` and `scriptInProject()` checked lexically-normalized `writeTargets()`/`readTargets()`, missing symlink+`..` redirect escapes like `> sublink/../outside.txt` | Resolve redirect `r.word` (and `..`-bearing path args) in filesystem order via `resolveFilesystemPath()` before checking `pathGlob`, protected/secret writes, and self-overwrite + regression test |
| B8 | 2026-12-13 | `shellPreScriptArgs()` in `src/parse.ts` did not consume Bash `-O`/`+O` shopt option names, stopping early and missing later `-c`/`-s` flags | Consume option value after `-O`/`+O` (and short clusters ending in `O`) in `shellPreScriptArgs()` + regression test |
| B9 | 2026-12-13 | `extractScript()` filtered `realPath` in `PROGRAM_DIRS` before `matchScript()` could match a retargeted direct-script symlink by `invocationPath` | Move `PROGRAM_DIRS` `realPath` check from `extractScript()` to `scriptPathPolicy()` so retargeted pins still match by `invocationPath` and fail closed as `unverifiable` + regression test |
| B10 | 2026-12-13 | `Allow once` in `extensions/guard.ts` skipped post-approval checksum/identity reverification when the card displayed a verified script digest | Reverify displayed script checksums and symlink identity on `Allow once` as well as `save-script`, blocking on mid-card tamper + regression test |
| B11 | 2026-12-13 | `extensions/guard.ts` only added `savedScripts` to `activeScriptRuns`, missing verified script runs whose pin failed to persist on disk | Return `verifiedScriptPaths` from `ask()` independently of persistence and register them in `activeScriptRuns` + regression test |
| B12 | 2026-12-13 | `RuleStore.saveScript()` restored only in-memory lists if persisting a cleared project shadow failed after writing the global file | Snapshot prior file contents and roll back already-persisted scopes on failure (or report partial save if rollback fails) + regression test |
| B13 | 2026-12-13 | `inspectScriptEntry()` let `fs.lstatSync` throw `EACCES`/`ENOTDIR` on inaccessible/non-directory parent paths, aborting `/guard scripts`, `/guard list`, and the Scripts picker | Guard `lstatSync` in `inspectScriptEntry()` and return `{ status: "unverifiable" }` on lookup errors + regression test |
| B14 | 2026-12-13 | Fallback `shownScripts` in `extensions/guard.ts` used `plan.scriptTarget.path` without `invocationPath`, letting a retargeted symlink slip past `Allow once` when no pin offer was available | Carry `invocationPath` on `plan.scriptTarget` and always include it in `shownScripts` for `Allow once` reverification + regression test |
| B15 | 2026-12-13 | `redirectFileTargets()` and `scriptInProject()` resolved outer block/subshell redirects against inner `c.cwd` after `cd`, causing false rejections when outer redirects were opened in the caller's cwd | Preserve opening `Redirect.cwd` in `src/parse.ts` and resolve relative redirects against `r.cwd ?? c.cwd` in `src/scripts.ts` and `src/offers.ts` + regression test |
| B16 | 2026-12-13 | `RuleStore.serializeScript()` wrote literal project `~` directories as `~/...`, which `resolveStoredPath()` expanded against `$HOME` on reload | Prefix project-relative paths starting with `~/` (or `~`) with `./` in `serializeScript()` + save/reload round-trip test |
| B17 | 2026-12-13 | `checkV3CallSafety()` passed full `--flag=value` tokens containing `..` to `resolveFilesystemPath()`, rejecting valid `--output=reports/../result.txt` operands | Extract path operands via shared `dotDotOperands()` in `src/scripts.ts` and `src/offers.ts` matching `pathArgs()` + regression test |
| B18 | 2026-12-13 | Background overlap scan in `scriptCallInvalidReason()` flagged foreground writers running after an unconditional top-level bare `wait` when the call also ended in `wait` | Track provable top-level join epochs (`SimpleCommand.bgEpoch`) in `src/parse.ts` and bound overlap scanning to the same epoch (staying conservative when unepoched) + regression test |
| B19 | 2026-12-13 | `RuleStore.saveScript()` rollback called `persist()` when a scope file was absent before the failed transaction, leaving a newly created or stale file on disk | Add `readSnapshot`/`deleteFile` to `FsLike`/`nodeFs`, fail before writing on snapshot read errors, and delete newly-created files on rollback + regression test |
