# Experimental `prove` (Step L1)

`--experimental=prove` adds read-only checking, infix rendering, and bounded concrete
evaluation for portable `zerolang-spec-v1` routine specifications (`spec.json`).

Without `--experimental=prove` (or `ZERO_EXPERIMENTAL=prove`), the stable CLI surface
and exit codes are unchanged.

## Commands

```sh
zero --experimental=prove spec-check --spec <path> [--contract <path>]
zero --experimental=prove spec-fmt   --spec <path> [--contract <path>]
zero --experimental=prove spec-eval  --spec <path> --cases <path> [--contract <path>] [--max-iters <n>]
```

- `spec-check`: parses `spec.json` with the closed RFC 8259 JSON parser (refusing
  unknown keys, duplicate keys, and inputs over 1 MiB), runs static sort checking, and
  optionally imports parameter/result sorts and bounds from `contract.json`.
- `spec-fmt`: prints a deterministic read-only infix rendering of `spec.json` for human
  review and downward intent audit.
- `spec-eval`: evaluates `requires`, `lets`, guarded `folds`, `ensures`, bounded
  `forall_u64`/`exists_u64`, pre/post `load_u8`/`load_u64`, and frame predicates against
  a JSON file of concrete known-answer cases.

## `zerolang-spec-v1` rules

- **Sorts:** `u8`, `u32`, `u64`, `u65`, `bool`. Every AST node has one static sort and
  mismatches fail closed with `spec-type-error`.
- **Portable acceptance criteria only:** register expressions (`reg`) are refused in
  `spec.json` (reserved for per-arch `<arch>/proof.json` hints).
- **Contract import:** when `--contract` is supplied, `params` and `returns` come from
  `contract.json` (duplicating them in `spec.json` is refused), `syscall:*` contracts
  are refused (`spec-unsupported-syscall`), and `spec.requires` must be `[]` so every
  precondition stays in `contract.json` until call-site `requires` enforcement lands.
- **Stack-aware frame rule:** `mem_unchanged_all` and `frame_outside` cover all memory
  outside declared writable parameter spans and outside the routine's private stack
  window `[rsp0 - abi.stack_bytes - red_zone_bytes, rsp0)`.
- **Fail-closed concrete evaluation:** out-of-span reads (including reads past declared
  `span_bytes` on oversized fixture buffers and `fold_at` indices past the fold's
  declared `count`) fail with `out-of-span-load`, `memory.disjoint_pairs` overlaps fail
  with `contract-precondition-failed`, total quantifier and fold steps across the entire
  evaluation share one budget (`--max-iters`, default `65536`, failing with
  `concrete-eval-bound`), and division or remainder by zero fails with `eval-div-zero`.
