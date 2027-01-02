# Proving routines (`zero prove`)

Note: proof commands have graduated to the main `zero` CLI. See `docs/content/docs/prove.mdx` for
the current reference covering all eight proof commands (`prove`, `prove-all`, `spec-check`,
`spec-fmt`, `spec-parse`, `spec-eval`, `scaffold`, `verify-receipt`), `zero coverage --with-proofs`,
and `zero lsp --with-proofs`. `--experimental=prove` and `ZERO_EXPERIMENTAL=prove` remain accepted
as deprecated no-ops for one release. `--smt-only` is deprecated and produces unsealed receipts.

## Commands

```sh
zero spec-check     --spec <path> [--contract <path>] [--target linux-x86_64|linux-aarch64|wasm32|wasm64|wasm32-threads|wasm64-threads]
zero spec-fmt       --spec <path> [--contract <path>] [--target linux-x86_64|linux-aarch64|wasm32|wasm64|wasm32-threads|wasm64-threads] [--compact]
zero spec-parse     (--expr <text> | --input <path>) [--spec <path>] [--contract <path>] [--target <id>]
zero spec-eval      --spec <path> --cases <path> [--contract <path>] [--target linux-x86_64|linux-aarch64|wasm32|wasm64|wasm32-threads|wasm64-threads] [--max-iters <n>]
zero scaffold       (--hex <path> | --dir <bundle>) [--spec <path>] [--contract <path>] [--target <id>]
zero prove          (--hex <path> [--offset <hex> --length <n>] | --elf <path> --symbol <name> [--symbol-va <va>]) --spec <path> [--contract <path>] [--hints <path>] [--profile <id> | --smt-only] [--callee <spec>] [--callee-tail <spec>] [--fragment-exit <off>] [--emit-smt2 <dir>] [--solver none|z3|bitwuzla|portfolio|auto] [--timeout-ms <n>] [--rlimit <n>]
zero prove          --target linux-aarch64 (--hex <path> [--offset <hex> --length <n>] | --elf <path> --symbol <name> [--symbol-va <va>]) --spec <path> [--contract <path>] [--hints <path>] [--profile <id> | --smt-only] [--fragment-exit <off>] [--mode full|functional|side-channel] [--ct-model aarch64-dit-v1] [--emit-smt2 <dir>] [--solver none|z3|bitwuzla|portfolio|auto] [--timeout-ms <n>] [--rlimit <n>]
zero prove          --target wasm32|wasm64|wasm32-threads|wasm64-threads (--wasm <path> | --hex <path>) --func <name|index> --spec <path> [--hints <path>] [--concurrency-model single-thread-atomics|interference-havoc] [--blocking-context main|worker] [--mode full|functional|side-channel] [--ct-model wasm32-ct-v1|wasm32-ct-strict-v1|wasm64-ct-v1|wasm64-ct-strict-v1|wasm32-threads-ct-v1|wasm64-threads-ct-v1] [--emit-smt2 <dir>] [--solver none|z3|bitwuzla|portfolio|auto] [--timeout-ms <n>] [--rlimit <n>]
zero prove-all      (--manifest <path> | --dir <path>) [--jobs <n>] [--format json|ndjson] [--solver none|z3|bitwuzla|portfolio|auto]
zero verify-receipt --receipt <path> (--hex <path> | --wasm <path> | --dir <bundle>) --spec <path> [--key <path>]
```

- `prove` (`linux-x86_64`, `linux-aarch64`, `wasm32`, or `wasm64`): for `linux-x86_64`, verifies the routine
  with `verifyLeafWithStates` under `--profile` (default `zerolang-func-v2`, refusing with
  `VERIFY_FAILED` / `prove-verify-failed` before side-channel checking or VC emission if
  verification fails). When `spec.json` declares a `secrets` block and `--mode` is not
  `functional`, runs the x86-64 side-channel taint verifier (`--ct-model`, default
  `x86_64-doitm-v1`, requiring `--contract`) to prove constant-time execution (no
  secret-dependent branches, memory addresses, or variable-latency instructions) and secret
  erasure on every `ret` (all non-return GPR lanes, vector lanes, mask registers, status flags,
  private stack and red-zone bytes, and non-output writable memory). Any `secrets.erase.memory`
  spans are additionally discharged as SMT postcondition VCs asserting zeroed post-execution
  bytes. On x86-64 it defaults `--profile` from `contract.isa_profile` when `--contract` is
  supplied (otherwise `zerolang-func-v2`), decodes with `decodeLeaf`, and lowers scalar integer,
  16/32/64-bit `bsf`/`bsr`/`tzcnt`/`lzcnt`, BMI1 `blsr`/`blsmsk`/`blsi`/`andn`, BMI2 `bzhi`,
  `popcnt`, SSE2 integer vector instructions (`zerolang-simd-v1`), AVX2 (VEX) integer forms at 128
  and 256 bits (`zerolang-avx2-v1`: bitwise, compare, `vptest`, modular and saturating arithmetic,
  min/max, multiplies, shuffles, packs/unpacks, cross-lane permutes, `vinserti128`/`vextracti128`,
  immediate/register/variable shifts, `vpmovmskb`, aligned and unaligned moves, broadcasts, and
  `vzeroupper`), and AVX-512 EVEX integer forms plus `k0`-`k7` opmasks (`zerolang-avx512-v1`, 128,
  256, and 512 bits, unmasked, merging `{k1}`, and zeroing `{k1}{z}` with per-lane masked memory
  fault suppression) through the two-tier IR (`zerolang-ir-x64-v1`) with decoder semantic-field
  cross-checking, refusing `havoc`-tier instructions fail-closed (SSE/AVX floating point, SSSE3
  `pshufb`, unmodeled VEX forms such as `vpmaddubsw`, `bextr`, and `shlx`, gather/scatter
  `vpgather*`, and compress/expand stay `havoc`). Under `x86_64-doitm-v1`, side-channel receipts
  bind `doitm_list_revision` (`2024-03`) alongside `latency_table_sha256`.
  Per-architecture `proof.json` hints support vector
  predicates (`vec_broadcast_eq`, `vec_eq`, `vec_lane`, `vec_lane_sum`) and opt-in fixed-point
  loop auto-framing (`"auto_frame": true`, default `false`). `reg_bindings` and `ret_bindings`
  normally name one register each, and may instead carry a subtractive delta so a kernel whose ABI
  passes an end pointer and returns a pointer can still prove a spec written in offsets:
  `"len": {"reg": "r12", "minus_reg": "rdi"}` binds `len = r12 - rdi` at entry, and
  `"index": {"reg": "rdi", "minus_param": "p"}` binds `index = rdi - p` at return. Deltas need a
  `u64` parameter or result (never a flag, and never the subtrahend of a pointer parameter
  binding), a distinct subtrahend register, and `linux-x86_64` or `linux-aarch64`. Hint invariants
  may also mention `entry_reg` (`{"op": "entry_reg", "name": "rsp", "sort": "u64"}`), a register's
  value at routine entry, so a routine that pushes its own frame before its loop can pin that frame
  at the cutpoint (`rsp == entry.rsp - 16`). `entry_reg` and the vector predicates are refused in
  portable `spec.json`. `forall_stride` and a per-invariant `unroll` discharge a goal `forall j < hi`
  as `forall j < hi - stride` plus the `stride` instances in `[hi - stride, hi)`, turning the block a
  loop just consumed into concrete byte facts instead of a case split at a symbolic index. The prefix
  is clamped when `hi < stride`, and the instances carry their own range guards, so the rewritten
  goal still implies the original. On `linux-x86_64`, unsigned 64-bit `div r64` (`divU64`) and
  `repne scasb` are lifted at exact tier, and `--callee` / `--callee-tail` recursively prove callees
  and check summary entailment against `rsp` after `call` pushes its return address, private stack
  bounds, and return-slot separation for all pointer parameters (retaining callee and entailment
  query records in receipts and cache keys). The reduction checker (`reduction-check.ts`) enforces
  Skolem freshness and exact branch discharge across case splits. Both `linux-x86_64` and
  `linux-aarch64` accept `--elf <path> --symbol <name> [--symbol-va <va>]` to prove relocation-free
  ELF64 function symbols directly. For `linux-aarch64`, `prove` verifies with `verifyLeaf` under
  `--profile` (default `zerolang-leaf-arm64-v1` or the contract's AArch64 profile such as
  `zerolang-neon-arm64-v1`) or runs `--smt-only` with SMT memory read/write bounds, return integrity
  (`x30`/`sp`), 16-byte `sp` alignment, loop hints, strided unrolling, `auto_frame`, `ret_exprs`,
  `entry_reg`, and `--fragment-exit`, decodes with `decodeArm64Leaf`, and models exact AArch64
  32-bit `w` zero-extension, PSTATE NZCV flags, AAPCS64 register bindings, and ARMv8.0-A integer
  NEON lanes (`ld1`/`st1`/`ld1r`, `shrn`/`shrn2`, `addp`, `xtn`/`xtn2`, `sli`/`sri`, `usra`/`ssra`,
  `tbl`/`tbx`, `cnt`, `rev*`, compares, reductions, shuffles, bitwise, arithmetic, and shifts). For
  `wasm32`, `wasm64`, `wasm32-threads`, and `wasm64-threads`, `prove` decodes modules with
  `decodeWasmModule` (Core + Bulk including overlapping `memory.copy`, `br_table`, `global.get`,
  `rotl`/`rotr`, `popcnt`, `i64.clz`, `div_s`/`rem_s`, `extend*_s`, Fixed-Width and Relaxed SIMD128
  including parameterized `relaxed_min`/`max`/`trunc` under `--fp-model ieee`, all 67 `0xfe` atomics
  on threads targets, Memory64 64-bit linear memory up to `2^48` pages in exact `U65`, 66-bit load/store
  end checks, and 65-bit `memory.fill`/`memory.copy` bounds on `wasm64`), supports Wasm hint parity
  (`forall_stride`, per-invariant `unroll`, `vec_*`, `entry_reg`, `ret_exprs`, and `local0`..`local255`),
  and emits exact unsigned linear-memory trap-freedom VCs. Threads proving defaults to `--concurrency-model
  single-thread-atomics` (unshared linear memory only) and supports opt-in `--concurrency-model
  interference-havoc` for shared-memory trap-safety proofs. Every target lowers
  instructions to SMT-LIB2 over flat byte memory, fails closed on unmodeled instructions or missing
  loop invariants or ranking measures, checks non-vacuity (`sat`) plus all proof VCs (`unsat`) via
  `z3` or `bitwuzla` (supporting deterministic `--rlimit` step budgets and the stability regression
  gate in `scripts/prove-stability-gate.ts`, or emitting `.smt2` deterministically with
  `--solver none`), and emits a frozen `zerolang-proof-receipt-v2` JSON receipt (schema:
  `docs/schemas/zerolang-prove-report-v2.schema.json`, normative reference:
  `docs/experimental/prove-report-v2.md`) binding `schema`, `lowering`, `ir_schema`, `target`,
  `proof_mode`, `profile`, `code_sha256`, `code_va`, `rodata_va`, `rodata_offset`, `rodata_bytes`,
  `rodata_sha256`, `elf_segment_align`, `spec_sha256`, `hints_sha256`, `vc_set_sha256`,
  `solved_query_set_sha256`, `solver`, `solver_version`, `counterexample` (extracted strictly from
  the unweakened condition on `REFUTED`), and `side_channel`.

- `spec-check`: parses `spec.json` with the closed RFC 8259 JSON parser (refusing
  unknown keys, duplicate keys, and inputs over 1 MiB), runs static sort checking, and
  optionally imports parameter/result sorts and bounds from `contract.json`.
- `spec-fmt`: prints a deterministic read-only infix rendering of `spec.json` for
  comparison with `intent.md`.
- `spec-eval`: evaluates `requires`, `lets`, guarded `folds`, `ensures`, bounded
  `forall_u64`/`exists_u64`, pre/post `load_u8`/`load_u64`, and frame predicates against
  a JSON file of concrete known-answer cases.

## `zerolang-spec-v1` rules

- **Sorts:** `u8`, `u16`, `u32`, `u64`, `u65`, `u128`, `bool`, `f32`, `f64`, `vec4f`,
  `vec2d`, `v128`. Every AST node has one static sort and mismatches fail closed with
  `spec-type-error`. Signed bitvector arithmetic (`sdiv`, `srem`) and comparisons (`slt`,
  `sle`, `sgt`, `sge`) map 1-to-1 to SMT-LIB2 `QF_ABV`, with mandatory non-zero and
  non-`INT_MIN / -1` definedness obligations on `sdiv`/`srem`.
- **Portable acceptance criteria only:** register expressions (`reg`) are refused in
  `spec.json` (reserved for per-arch `<arch>/proof.json` hints).
- **Contract import & `spec.requires`:** when `--contract` is supplied, `params` and
  `returns` come from `contract.json` (duplicating them in `spec.json` is refused) and
  `syscall:*` contracts are refused (`spec-unsupported-syscall`). Contracted routines may
  declare relational `spec.requires` preconditions: every callee `requires` clause is
  discharged at verified `--callee` call sites, while top-level ABI entrypoint proofs with
  non-empty `spec.requires` downgrade to `CONDITIONAL_PROVED` with explicit
  `caller_premises` and an unattested `caller_requires_unverified` ledger entry.
- **Loads & folds:** memory loads support `load_u8`, `load_u16`, `load_u32`, `load_u64`,
  `load_f32`, and `load_f64`. `SpecFold` supports `u8`, `u16le`, `u32le`, `u64le`,
  `f32le`, and `f64le` elements, `u32` or `u64` count parameters or `SpecExpr` counts,
  optional `idx` inside `step`, and `mem: "pre" | "post"` (`post` folds are allowed only
  in `ensures`). Expression nesting is capped at `MAX_SPEC_DEPTH = 128`.
- **Stack-aware frame rule:** `mem_unchanged_all`, `frame_outside`, and
  `frame_outside_many` (`regions[]`) cover all memory outside declared writable parameter
  spans and outside the routine's private stack window
  `[rsp0 - abi.stack_bytes - red_zone_bytes, rsp0)`.
- **Disjoint pairs:** `memory.disjoint_pairs` assumes only that two non-empty spans do not
  overlap. A span of length 0 covers no byte, so it may sit anywhere, including inside the
  other span, and a pair says nothing about an empty pointer.
- **Fail-closed concrete evaluation:** out-of-span reads (including reads past declared
  `span_bytes` on oversized fixture buffers and `fold_at` indices past the fold's
  declared `count`) fail with `out-of-span-load`, `memory.disjoint_pairs` overlaps fail
  with `contract-precondition-failed`, total quantifier and fold steps across the entire
  evaluation share one budget (`--max-iters`, default `65536`, failing with
  `concrete-eval-bound`), division or remainder by zero fails with `eval-div-zero`, and
  signed `INT_MIN / -1` or `INT_MIN % -1` fails with `eval-sdiv-overflow`.
