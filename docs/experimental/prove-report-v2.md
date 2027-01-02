# Frozen `prove` Report Format (`zerolang-proof-receipt-v2`)

This document is the normative reference for the JSON output emitted by `zero prove`.
Its machine-readable schema lives at [`docs/schemas/zerolang-prove-report-v2.schema.json`](../schemas/zerolang-prove-report-v2.schema.json).

## Compatibility and versioning

- Every SMT proof receipt carries `"schema": "zerolang-proof-receipt-v2"`.
- Top-level and nested object shapes are frozen under `v2`: consumers may rely on the documented field names, value types, digest formats, and exit codes.
- Additive optional fields may be introduced without changing `schema`. Removing, renaming, or repurposing any frozen field requires a new schema version (`zerolang-proof-receipt-v3`).
- `parseAndValidateProofReceipt` accepts `zerolang-proof-receipt-v2` (and marks pre-v2 receipts as `legacy: true`) while failing closed on unknown schema identifiers. `validateProveReportV2` enforces the complete closed `v2` receipt contract.

## Exit codes

| Exit code | Meaning |
| --- | --- |
| `0` | Command succeeded (`PROVED`, `FUNCTIONAL_PROVED`, `SIDE_CHANNEL_PROVED`, or `--clear-cache`) |
| `1` | Proof unproved (`--solver none` or zero VCs checked), refuted, vacuous, unknown, solver error, verifier or side-channel failure, unmodeled instruction, or input refusal |
| `2` | Usage error (printed as one JSON line `{"ok":false,"code":"usage","message":"..."}` on stderr) |

## `zerolang-proof-receipt-v2` fields

| Field | Type | Meaning |
| --- | --- | --- |
| `schema` | `"zerolang-proof-receipt-v2"` | Frozen receipt schema version |
| `lowering` | `"x64-ir-v1" \| "arm64-v1" \| "wasm32-v1" \| "wasm64-v1" \| "wasm32-threads-v1" \| "wasm64-threads-v1"` | Target SMT lowering version |
| `ir_schema` | `"zerolang-ir-x64-v1" \| null` | IR schema identifier (`"zerolang-ir-x64-v1"` on `x64-ir-v1`, `null` on `arm64-v1`, `wasm32-v1`, `wasm64-v1`, `wasm32-threads-v1`, and `wasm64-threads-v1`) |
| `ok` | `boolean` | `true` iff `verdict` is `PROVED`, `FUNCTIONAL_PROVED`, or `SIDE_CHANNEL_PROVED` |
| `verdict` | string | One of `PROVED`, `FUNCTIONAL_PROVED`, `SIDE_CHANNEL_PROVED`, `UNPROVED`, `REFUTED`, `VACUOUS`, `UNKNOWN`, `ERROR` |
| `target` | `"linux-x86_64" \| "linux-aarch64" \| "wasm32" \| "wasm64" \| "wasm32-threads" \| "wasm64-threads"` | Target architecture |
| `code` | string | `"ok"` on success, or stable failure code (`prove-no-solver`, `prove-no-vcs-checked`, `prove-refuted`, `prove-vacuous`, `prove-unknown`, `prove-solver-disagreement`) |
| `proof_mode` | `"full" \| "functional" \| "side-channel"` | Proof mode selected via `--mode` |
| `profile` | string | Static verifier profile ID or `"smt-only"` |
| `code_bytes` | integer | Routine slice byte length (`>= 1`) |
| `insn_count` | integer | Decoded instruction count |
| `code_sha256` | `sha256:<64 hex>` | SHA-256 digest of the exact routine bytes |
| `code_va`, `rodata_va` | integer \| `null` | Virtual addresses when linked, else `null` |
| `rodata_offset`, `rodata_bytes`, `elf_segment_align` | integer \| `null` | Contract `.rodata` layout facts when a contract declares `.rodata`, else `null` |
| `rodata_sha256` | `sha256:<64 hex>` \| `null` | Contract `.rodata` SHA-256 when present |
| `contract_sha256` | `sha256:<64 hex>` \| `null` | SHA-256 of `--contract` file when provided |
| `spec_sha256` | `sha256:<64 hex>` | SHA-256 of `--spec` file |
| `hints_sha256` | `sha256:<64 hex>` \| `null` | SHA-256 of `--hints` file when provided |
| `bindings_sha256` | `sha256:<64 hex>` \| `null` (optional) | Canonical SHA-256 over theorem-relevant hint bindings (`reg_bindings`, `ret_bindings`, `ret_exprs`) when `--hints` is provided |
| `vc_set_sha256` | `sha256:<64 hex>` | Deterministic SHA-256 over every emitted VC |
| `solved_query_set_sha256` | `sha256:<64 hex>` \| `null` | Deterministic SHA-256 over every solved query record (`null` when `--solver none`) |
| `solver` | `"none" \| "z3" \| "bitwuzla" \| "cvc5" \| "portfolio"` | Active solver label |
| `solver_version` | string \| `null` | Primary solver `--version` line |
| `solver_mode` | `"none" \| "single" \| "portfolio"` | Solver execution mode |
| `secondary_solver` | `"z3" \| "bitwuzla" \| "cvc5" \| null` | Secondary solver in portfolio or crosscheck runs |
| `secondary_solver_version` | string \| `null` | Secondary solver `--version` line |
| `crosscheck` | object | `{ enabled, agreed, disagreed, ineligible }` |
| `rlimit` | integer \| `null` (optional) | Deterministic per-query step limit when `--rlimit` is supplied |
| `cache` | object (optional) | `{ enabled, hit, key }` on solver runs |
| `counterexample` | object \| `null` | Concrete unweakened counterexample when `verdict` is `"REFUTED"`, otherwise `null` |
| `vcs` | array | Per-VC reports (`name`, `kind`, `status`, `ms`, optional `steps`, `sha256`, `reduction_checked`, `reduction_status`, `solved_query_digests`, optional `detail`) |
| `solved_queries` | array | Every dispatched solver query (`vc_name`, `role`, `part_index`, `query_sha256`, `solver`, `status`, `ms`, optional `steps`, `reduction_checked`, `callee_target`, optional `detail`) |
| `side_channel` | object | Constant-time and secret-erasure attestation (`{ checked: false }` or full CT model/table hashes) |
| `experimental` | `"prove"` (optional legacy) | Legacy marker from pre-graduation `--experimental=prove` receipts (omitted on current `zero prove` output) |
| `concurrency_model` | `"single-thread-atomics"` \| `"interference-havoc"` (`wasm*-threads-v1` only) | Required on `wasm32-threads-v1` / `wasm64-threads-v1` lowerings, forbidden on legacy lowerings |
| `shared_memory` | boolean (`wasm*-threads-v1` only) | Must be `false` under `single-thread-atomics`. `true` or `false` under `interference-havoc` |
| `atomics_count` | integer >= 0 (`wasm*-threads-v1` only) | Count of `0xfe` instructions in the proved function body |
| `proof_scope` | `"post-instantiation-invocation"` (`wasm*-threads-v1` only) | Explicit invocation scope of the proof certificate |
| `blocking_context` | `"main" \| "worker"` (`wasm*-threads-v1` only) | Declared embedding context (`--blocking-context`), bound into proof cache keys |
| `entry_abi_granted` | `boolean` (`wasm*-threads-v1` only) | Whether leaf `(ptr, len)` ABI preconditions were assumed |
| `ptr_align` | `1 \| 2 \| 4 \| 8 \| 16` (`wasm*-threads-v1` only) | Assumed alignment of entry parameter 0 |
| `host_memory_model_unverified` | `true` (`wasm*-threads-v1` only) | Explicit attestation that host runtime memory-model lowering is outside the SMT proof |

## Unweakened counterexample contract

When `verdict` is `"REFUTED"`, `zero prove` extracts a concrete counterexample strictly from the **unweakened** verification condition:

- **Never from weakened reductions:** quantifier-free weakenings (`qfSmt2`, `qfParts`) and LIA fast-path translations are sound only for `unsat`. A `sat` result on any weakened query never produces a counterexample and never directly causes `REFUTED`.
- **Two valid unweakened sources:**
  - `"original"`: the exact unweakened VC (`vc.smt2`).
  - `"refute_confirmation"`: a structurally verified strengthening (`vc.refuteSmt2`) containing every declaration and assertion of `vc.smt2` plus extra `(assert ...)` bounds (`isSoundStrengtheningOf(vc.smt2, vc.refuteSmt2)`), so every model satisfies `vc.smt2`. If the structural check fails, extraction falls back directly to `vc.smt2` (`source: "original"`).
- **Counterexample fields:**
  - `vc_name`: name of the refuted proof VC in `vcs`.
  - `source`: `"original"` or `"refute_confirmation"`.
  - `unweakened`: always `true`.
  - `query_sha256`: SHA-256 of the exact unweakened SMT-LIB2 query solved to produce the model.
  - `solver`: `"z3"`, `"bitwuzla"`, or `"cvc5"`.
  - `assignments`: deterministically sorted array of `{ name, sort, value }` scalar assignments (`Bool`, `Int`, `(_ BitVec N)`, with bit-vectors normalized to lowercase `#x...` when bit-width is a multiple of 4), capped at 128 symbols.
  - `truncated`: `true` if the unweakened query declared more than 128 scalar constants.
- If model extraction times out or fails to confirm `sat` on the unweakened condition, `counterexample` is `null` rather than emitting an unverified or weakened model.

## Non-receipt reports

Before VC solving runs, `zero prove` may return one of six structured non-receipt variants defined in `docs/schemas/zerolang-prove-report-v2.schema.json`:

- `side_channel_only_receipt`: `--mode side-channel` with zero Tier-2 SMT memory-erasure obligations (`verdict: "SIDE_CHANNEL_PROVED"`, `vc_set_sha256: null`).
- `verify_failed_report`: static leaf verification or `--smt-only` decode/forbidden-op gate failure (`verdict: "VERIFY_FAILED"`, `verify_code`, `offset`).
- `side_channel_failed_report`: constant-time or erasure violation (`verdict: "SIDE_CHANNEL_FAILED"`, `code: "ct-*"`).
- `unmodeled_or_error_report`: unmodeled instruction (`verdict: "UNMODELED"`) or lowering/configuration failure (`verdict: "ERROR"`).
- `clear_cache_report`: `--clear-cache` result (`action: "clear-cache"`, `removed_entries`, `freed_bytes`).
- `refusal_report`: malformed input file, symlink, or spec/hints/contract validation refusal (`ok: false`, `code`, `message`).
