# Spec format

Reference for `SPEC.md` used by `/spec`, `/build`, `/check`, and `/backprop`.

## Layout

Single-file layout at repo root (`SPEC.md`). Switch to split layout (`spec/C.<area>.md`, `spec/T.done.md`, `spec/B.md`) only if `SPEC.md` exceeds 45 KB.

A separate feature may live in its own root file `SPEC-<topic>.md` with the same sections. Its `V`, `T` and `B` ids continue from the highest id in any spec file, so every id stays unique across files. Current files: `SPEC.md` (checksum-pinned scripts, `V1`-`V16`, `T1`-`T7`, `B1`-`B19`), `SPEC-decidable.md` (`V17`-`V33`, `T8`-`T20`, `B20`-`B29`), `SPEC-boundary.md` (session boundary, `V34`-`V40`, `T21`-`T28`, `B30`-`B34`).

## Sections

- `§G`. Goal. One terse line stating what the change achieves.
- `§C`. Constraints. Stack, module boundaries, security limits, verification commands, non-goals, and known limits.
- `§I`. Interfaces. Public and cross-module contracts keyed as `I.<name>`, with exact paths, types, signatures, config keys, and commands.
- `§V`. Invariants. Monotonic numbered rules (`V1`, `V2`, ...) that tests or static checks can assert. Never reuse an id.
- `§T`. Tasks. Optional `Order (...): T1, T2, ...` line followed by a pipe table `id|status|task|cites`. Status values are `.` (pending), `~` (in progress), and `x` (done). Each `cites` cell lists the `V<n>` and `I.<name>` ids that task touches.
- `§B`. Bugs (backprop log). Pipe table `id|date|cause|fix` with monotonic `B<n>` ids. Appended by `/backprop` when verification fails or a bug is reported.

## Caveman notation

Use terse clauses in `SPEC.md` and preserve file paths, identifiers, flags, and commands verbatim in backticks.

| Symbol | Meaning |
|---|---|
| `∀` | for all |
| `∃` | exists |
| `→` | implies or transitions to |
| `!` | must hold |
| `⊥` | forbid or never |
| `∈` / `∉` | in / not in |
| `⊆` | subset of |
| `≤` / `≥` / `≠` | comparison |

## Build contract

1. `/build` flips only the `status` cell in `§T` (`.` to `~`, then `~` to `x` after verification passes).
2. Each task becomes `x` only when typecheck and that task's targeted verification command exit 0, and tests cover the slice of cited `§V` owned by that task.
3. The final task runs the full test suite and confirms every `§V` holds end-to-end with no regression.
4. On verification failure caused by a spec gap or wrong assumption, run `/backprop` to update `§B` and `§V` before retrying.
