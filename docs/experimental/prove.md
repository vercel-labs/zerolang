# Experimental `prove` (Steps L1, L2 & L3)

`--experimental=prove` adds read-only checking, infix rendering, bounded concrete
evaluation, and x86-64 / wasm32 SMT functional-correctness proofs for portable
`zerolang-spec-v1` routine specifications (`spec.json`) and per-arch
`zerolang-proof-hints-v1` files.

Without `--experimental=prove` (or `ZERO_EXPERIMENTAL=prove`), the stable CLI surface
and exit codes are unchanged.

## Commands

```sh
zero --experimental=prove spec-check --spec <path> [--contract <path>]
zero --experimental=prove spec-fmt   --spec <path> [--contract <path>]
zero --experimental=prove spec-eval  --spec <path> --cases <path> [--contract <path>] [--max-iters <n>]
zero --experimental=prove prove      --hex <path> [--offset <hex> --length <n>] --spec <path> [--contract <path>] [--hints <path>] [--profile <id>] [--mode full|functional|side-channel] [--ct-model x86_64-doitm-v1|x86_64-no-mul-v1] [--emit-smt2 <dir>] [--solver none|z3|bitwuzla|auto] [--timeout-ms <n>]
zero --experimental=prove prove      --target wasm32 (--wasm <path> | --hex <path>) --func <name|index> --spec <path> [--hints <path>] [--emit-smt2 <dir>] [--solver none|z3|bitwuzla|auto] [--timeout-ms <n>]
```

- `prove` (`linux-x86_64` or `wasm32`): for `linux-x86_64`, verifies the routine with `verifyLeafWithStates`
  under `--profile` (default `zerolang-func-v2`, refusing with `VERIFY_FAILED` /
  `prove-verify-failed` before side-channel checking or VC emission if verification fails). When
  `spec.json` declares a `secrets` block and `--mode` is not `functional`, runs the x86-64
  side-channel taint verifier (`--ct-model`, default `x86_64-doitm-v1`, requiring `--contract`)
  to prove constant-time execution (no secret-dependent branches, memory addresses, or
  variable-latency instructions) and secret erasure on every `ret` (all non-return GPR lanes,
  vector lanes, mask registers, status flags, private stack and red-zone bytes, and non-output
  writable memory). Any `secrets.erase.memory` spans are additionally discharged as SMT
  postcondition VCs asserting zeroed post-execution bytes. For `wasm32`, decodes modules with
  `decodeWasmModule` (Core + Bulk + SIMD128) and emits exact 64-bit unsigned linear-memory
  trap-freedom VCs. Lifts instructions to SMT-LIB2 over flat byte memory, fails closed on
  unmodeled instructions or missing loop invariants/ranking measures, checks non-vacuity (`sat`)
  plus all proof VCs (`unsat`) via the configured solver (or emits `.smt2` deterministically
  with `--solver none`), and binds `proof_mode`, `profile`, `code_sha256`, `contract_sha256`,
  `spec_sha256`, `hints_sha256`, `vc_set_sha256`, `solver`, `solver_version`, and `side_channel`
  (including `latency_table_sha256`, `transfer_tables_sha256`, and `cpu_timing_mode_attested: false`)
  into the JSON receipt. Verdicts are mode-specific (`PROVED` for `full`, `SIDE_CHANNEL_PROVED`
  for `side-channel`, `FUNCTIONAL_PROVED` for `functional` on a secret spec, `SIDE_CHANNEL_FAILED`
  on any constant-time or erasure violation).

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
