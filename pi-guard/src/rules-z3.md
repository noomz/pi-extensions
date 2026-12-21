# Z3 oracle for `contains` and `overlaps`

`test/z3.test.ts` checks the hand-written decision procedures in `rules.ts` against Z3 (`z3-solver`, WASM, dev-only). The encoding is in `test/z3/encode.ts`. Nothing here runs in the extension.

## What is checked

| Property | Z3 query | Failure means |
|---|---|---|
| `contains(a, b)` is sound | `matches(b) ∧ ¬matches(a)` must be UNSAT whenever `contains` returns true | S2 could save a rule wider than the one shown |
| `overlaps(a, b)` over-approximates, for allow × deny/ask pairs | `matches(a) ∧ matches(b)` SAT implies `overlaps` returns true | `conflicts()` misses a clash |
| The encoding is faithful | with every call variable pinned to a parsed subject, the encoding gives the same answer as TS `matches()` | the oracle checks the wrong semantics |

Incompleteness is reported, not failed: `contains` may return false for a provable containment, and `overlaps` may return true for disjoint rules.

## The abstract call

`matches()` reads a call only through these features, so the encoding uses one variable each:

- `tool` (bash, edit, write), `host` (with `hasHost`), `program`
- positional args `p0..pN` and `plen`, flags `f0..fN` and `flen` (names before `=`)
- `cwd` (with `cwdNull`), touched paths `t0..tN` and `tlen` (with `tNull` for an unresolved one)
- `path` and `pathProt` for edit and write, and `neverW` (`neverListEntry()` in `src/box/policy.ts`, SPEC-boundary `I.never`, `V37`; never written or, from `T22`, never read): an allow rule never matches an edit or write of a never-list entry, and `analyse()` refuses it. On real calls `neverW` implies `pathProt`, so the conjunct restates that exclusion; Dafny's `Covered` reads the same fact. `pathProt` is `protectedWrite() || projectFileReview()`, and the latter holds for every `personOnly()` path (`src/box/policy.ts`: never-written, credential, secret or hidden, spelled, resolved or through a dangling link), inside the project or not (review F3)
- free booleans for facts the effect table computes: `dynamic`, `ambiguous`, `net`, `privileged`, `onceOnly`, `protW` (a write to a protected path), `remoteRO`

The free booleans make each check hold for every combination of effect facts, including combinations no parsed command produces. So a SAT model is not always a real call. The test rebuilds a command from each model and runs the TS `matches()` on it. A mismatch is reported as CONFIRMED when a real command reproduces it, and as model-only otherwise. Model-only mismatches still fail the test, because `contains` and `overlaps` reason about rule structure only and must hold for any facts.

## Rules

`Encoding.parts()` mirrors `matches()` branch for branch, including the order-dependent exits:

- A deny or ask rule returns before the flag, path and network checks. It matches an unresolved positional (`DYN`) and, when the subcommand is ambiguous, any position holding its subcommand.
- `argv: []` is truthy, so a rule with it never matches an edit or write.
- A `readonly` (trust host) rule never matches an edit or write.
- An allow rule never matches a `git push` with a `+ref` (force) or `:ref` (delete) refspec.
- A `readonly` rule matches only on its host, only remote read-only commands, and only as an allow rule. `remoteRO` is free except for what `remoteReadonly()` guarantees: the program and first positional fit `READONLY_SHAPE` (src/effects.ts), no positional is unresolved, the subcommand is not ambiguous, and there is no network. `readonlyProgram()` checks the shape first, so the encoding cannot drift from it unnoticed: a read-only command outside the shape fails the faithfulness check.
- `flagHits` (getopt's reading): a short cluster such as `-rf` or `-r9` is denied when it holds a denied letter, and a long flag is denied when it is a prefix of three or more characters of a denied long flag (`--recur` for `--recursive`).

Globs become Z3 regexes with the semantics of `globRe()`. `*` and `?` stay within one path segment, `**` crosses segments, and a trailing `/**` also matches the directory itself.

## The bash route (SPEC-boundary V34, T22)

`ROUTE_SMT` in `test/z3/encode.ts` encodes `bashRoute()` (`src/route.ts`) on its own, apart from
`Encoding.parts()`, which encodes rule matching only. The verdict is an Int (0 allow, 1 ask, 2 deny) and every other
input a Bool; `outside` is `features()`'s `net` or a remote host, or the facts `outsideReason()` reads beyond them
(a host-only program, a push or publish tag). The V34 test checks two closed formulas (an allowed call with no outside
reason and no earlier wall is `box` on Seatbelt; without Seatbelt or a working box every route is `legacy`) and
replays each call Z3 finds inside a generated allow rule: the TS route equals the SMT route at the call's own facts.
T24 adds `job` (the call runs as a job, `Decision.job`): a job whose call could not run in the box (no Seatbelt, paused,
not configured, box off, no UI, an outside reason, walled) is `block` before every other branch, so a job never takes
`legacy` and a yes on its card is `box` or `block`; three closed formulas check it.

## The door verdict (SPEC-boundary I.door, V19, T23)

`DOOR_SMT` in `test/z3/encode.ts` encodes `doorFromFacts()` (`src/door/verdict.ts`) on its own, apart from
`Encoding.parts()`. Each fact `doorFacts()` computes is a Bool (the caller's run in flight, hard-deny, a saved deny rule,
the program class by name and by real path, found on the host `PATH`, box-writable, the argument class, a service start,
served by a door, a key refused this session, a marked session, an answer in scope) and `door` an Int (0 refuse, 1 card,
2 run). The I.door test checks three closed formulas (a refused program, a box-writable one or a refused argument is never
asked or run; a run has an answer and an unmarked session; a run not in flight is refused) and replays generated fact
combinations: the TS verdict equals the SMT verdict.

## The door-job verdict (SPEC-boundary I.job, I.keep, V23, T24 P3.2)

`DOOR_JOB_SMT` in `test/z3/encode.ts` encodes `doorJobFromFacts()` (`src/door/job.ts`) on top of `DOOR_SMT`: the door
call's facts and the door job's own (the run in flight, setuid or setgid, self-sandboxing, `tart run`, `tartOk` for
`TART_RUN_JOB`, a door-job key refused this session, jobs ready, a person present) are Bools and `doorJob` an Int (0
refuse, 1 card; there is no run). The I.job test checks closed formulas (a plain-door refusal, a setuid, self-sandboxing or
unprobed tart program, the helper, no person, jobs off, a refused key or a run not in flight never gets a card; a card
exists with an answer in scope and with the mark, so neither decides it) and replays generated fact sets: the TS verdict
equals the SMT verdict.

## Bounds

The surveys allow at most the longest `argv` + 2 positionals, 3 flags and 1 touched path. These bounds lose no counterexamples, because each flag and path condition is per element: a counterexample to "every flag (or path) passes" needs one witness, and "every element passes" over one element is the same condition. More touched variables make Z3's string solver answer `unknown`. Each query has a 20 s timeout. After several thousand queries one Z3 context starts answering `unknown` to easy queries, so on `unknown` the test replaces the context and asks again. A second `unknown` fails the test.

`¬matches(a)` is sent as one query per conjunct of `a` (`Encoding.negation()`), for the same reason.

In the surveys each flag variable ranges over a finite set of representatives (`flagUniverse()`). The set holds every literal flag either rule names, a short cluster for each subset of the denied letters (padded with a letter no rule uses), each proper prefix of a denied long flag, and one long flag that hits nothing. The rules can tell flags apart only by equality with their literals and by `flagHits`, which depends on which denied letters a cluster holds and on which denied long flags a long flag is a prefix of. Every flag behaves like one of the representatives, so the restriction loses no counterexample. Over this universe the denied flags are encoded as the list of covered representatives. Z3's string solver answered `unknown` to some queries where free or enumerated flag strings met a flag regex. The faithfulness check pins concrete flags and uses `str.prefixof`/`str.contains`.

## Findings (2026-11-18)

The surveys and a review found six holes. Holes 1–3 are in `contains` and were latent: S2 compares an offered rule with its `prepareSave()` form, which only narrows the path to an exact file, `dir/**` or `<root>/**`, so no current caller builds these pairs. Holes 4–6 are in `overlaps` and made `conflicts()` miss warnings (load, S4 save, and the card's "still blocks first" line). Each is now fixed in `rules.ts` and has a regression test in `test/rules.test.ts` and a control in `test/z3.test.ts`:

1. `contains`: with extra args on both sides, an allowed combined flag (`-rf`) slipped past a denied letter (`-r`).
2. `globContains`: `dir/**` was taken to contain `dir*`, `dir?` and `dir**`, which also match the sibling `dirX`.
3. `contains`: a rule with `tool: "*"` and `argv: []` was taken to contain an edit rule, although it matches no edit.
4. `overlaps`: it compared the path globs of bash deny/ask rules, which `matches()` ignores, so `conflicts()` missed clashes.
5. `overlaps`: it treated `trust <host>` as "no args", so a deny rule for a read-only command on that host was not reported as a conflict. The fix first went the other way and reported every deny/ask rule as a conflict with `trust <host>`; since 2026-11-25 `overlaps` asks `readonlyPossible()` whether the rule's command can be read-only, so `deny rm` or `deny git push` no longer clash with a trusted host.
6. `overlaps`: it rejected edit rules with different hosts, but `matches()` ignores the host of an edit. Found in review; the generator then gained edit/write rules, which it had produced in about 2% of draws.

## Wall cards (SPEC-boundary T22)

Three standalone checks, outside `Encoding.parts()` (which encodes rule matching only), carry `T20`'s Z3 duty for `V32` and `V33` and the `V37` offer rule (`test/z3/encode.ts` `WALL_SMT`, `wallOfferSmt`, `STILL_SMT`):

- `V32`: `ask` is `askFromFacts()` (`src/box/walls.ts`) over its ten facts. No model has a grant target without an attributed, absolute write that an answer may open (unsat); each of the 28 grant models is replayed through `askFromFacts()` and must give the same card.
- `V37`: Z3 picks a folder at or above a never entry (`NEVER_WRITTEN`, `HIDDEN_DIRS`, `HIDDEN_FILES`, `CREDENTIAL_PATHS`, `EXEC_DIRS`) and a name, such that the target is under no entry; each target is replayed through `wallAsk()` and no folder it offers may hold an entry or the home folder. The folders and names are indexes: the prefix relation is data, as the string theory's search did not finish.
- `V33`: `asked` is `stillAsked()`: answered for the session or refused is never asked again (unsat); all 8 models of (answered, refused, once) are replayed through `BoxState`.

## Run

`bun test test/z3.test.ts` (2000 cases per property, about 2 minutes on an Arch Linux benchmark host). `bun run test:z3` runs 10000.

## The built-in door verdict (SPEC-boundary V19, V20, V27, T23 P2.2)

`BUILTIN_SMT` in `test/z3/encode.ts` encodes `builtinFromFacts()` (`src/door/builtin.ts`) on its own, apart from
`Encoding.parts()`. Each fact `builtinFacts()` computes is a Bool, except the machine fact, which is defined, not free:
it holds only for ssh (`prog` 0) whose destination `dest` is the answered machine and whose remote script pi-guard can
read, and whose call no `-l`, `-p` or `-i` retargets (`retarget`). A push is git's (`prog` 3) or an ssh remote
script's (`prog` 0; Codex review of P2.2, F12). `mustAsk` (a saved ask rule or provenance, F14) asks like push and
marked. `kind` is an Int (0 refuse, 1 card, 2 run-local, 3 run-pin, 4 run-machine, 5 run-session). The V20 test checks
four closed formulas (a run on the machine answer is ssh to that destination; a push that reaches the host is asked or
refused; a marked session runs only a local exec without a card; every run names its answer in scope), then that the
TS order and the SMT order agree on generated facts. The F20 test runs production `builtinFacts()` on generated calls
and pins every fact but push and machine from it; push comes from an independent model (`test/door-oracle.ts`) and
machine from the SMT's own definition, so a fact the production gathering gets wrong shows up as a different kind.
