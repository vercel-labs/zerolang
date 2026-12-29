# Zerolang Assurance Model

This document defines the formal machine-state records, assurance axes, typed
evidence-fact partial order, cross-axis dependency caps, assumption taxonomy,
and deployable conjunction policies implemented by zerolang's verifier and
prover (`src/verify/assurance-policy.ts`, `src/experimental/prove/`).

## 1. Per-Architecture Machine-State Records (`State_arch`)

Each target defines an exact architectural state record over which static
verification and SMT verification conditions operate.

### 1.1 `State_x86_64` (`linux-x86_64`)

- **Control:** `rip : bv64`, `rflags : { cf, pf, af, zf, sf, of }`.
- **General-purpose registers:** `rax..r15 : bv64` (callee-saved set `{ rbx, rbp, r12, r13, r14, r15 }`, stack pointer `rsp`).
- **Vector / mask / FP control:** `zmm0..zmm31 : bv512` (aliasing `ymm0..15`, `xmm0..15`), `k0..k7 : bv64`, `mxcsr : bv32`.
- **Memory:** `M : bv64 -> bv8`, partitioned into executable ranges `R_X`, read-only data `R_RO`, caller-provided input/output spans, local stack frame, and return slot `[rsp_0, rsp_0 + 8)` (read-only for `ret`).
- **External transitions:** `syscall` sites confined to verified `allowed_syscalls` or audited `catalog/sys/*/x86_64` primitives.

### 1.2 `State_aarch64` (`linux-aarch64`)

- **Control:** `pc : bv64`, `nzcv : { n, z, c, v }`, link register `x30 : bv64`.
- **General-purpose registers:** `x0..x30 : bv64`, `sp : bv64` (16-byte aligned; `x18` platform-reserved and refused; callee-saved `{ x19..x29, x30 }`).
- **SIMD / FP control:** `v0..v31 : bv128` (callee-saved low 64 bits `d8..d15`), `fpcr : bv32`, `fpsr : bv32` (sticky `QC`).
- **Memory:** `M : bv64 -> bv8`, partitioned into executable ranges, rodata, caller spans, and 16-byte-aligned stack frame.
- **External transitions:** `svc #0` confined to verified `allowed_syscalls` or audited `catalog/sys/*/arm64` primitives.

### 1.3 `State_wasm` (`wasm32`, `wasm64`, `wasm32-threads`, `wasm64-threads`)

- **Control:** structured instruction pointer, operand value stack, typed locals `local_0..local_n`, and typed globals.
- **Linear memory:** `M : bv32 -> bv8` (`wasm32`) or `bv64 -> bv8` (`wasm64`) with byte length `mem_bytes = pages * 65536`; out-of-bounds accesses trap deterministically.
- **Shared memory (threads targets):** atomic operations (`0xfe` prefix) require natural alignment; host memory-model ordering guarantees are explicitly recorded as unverified premises (`wasm_host_memory_model_unverified`).

## 2. Assurance Axes and Total/Relational Properties

Verdicts are decomposed across 7 orthogonal axes (`ALL_ASSURANCE_AXES` in `src/verify/assurance-policy.ts`):

| Axis | Property |
|---|---|
| `cf` | Closed control-flow graph: every decoded instruction lies in bounds, every branch/call target lands on an instruction boundary, and indirect/raw-syscall escapes are refused. |
| `spatial` | Every memory read/write stays within proved readable/writable spans (plus read-only `[rsp_0, rsp_0 + 8)` return slot on `x86_64`). |
| `temporal` | Allocation liveness (`src/verify/alloc-liveness.ts`): no use-after-`munmap`, double-`munmap`, unchecked `mmap` return, or unproved permission violation. |
| `syscalls` | Every reachable `syscall` / `svc #0` is statically confined to declared `allowed_syscalls` or digest-verified `audited_syscall_primitive` bundles. |
| `functional` | For every admitted initial state `s in D` (`D` non-empty, checked via `vc_non_vacuity`), maximal executions terminate in states satisfying the routine's postcondition (`ensures`) and frame condition (`frame_outside`). |
| `ct_timing` | Two-trace non-interference over secret inputs under the declared CT model (`x86_64-doitm-v1`, `aarch64-dit-v1`/`v2`, `wasm32-ct-v1`, `wasm64-ct-v1`): identical branch/memory-address/variable-latency observations across any secret pair sharing public inputs. |
| `secret_erasure` | Secret-tainted scratch registers, stack slots, and declared memory spans are overwritten before routine return. |

## 3. Typed Evidence-Fact Partial Order and Cross-Axis Caps

Evidence on each axis is represented as a set of `EvidenceFact` tokens ordered strictly by **set inclusion** (`isEvidenceAtLeastAsStrong`), never by a collapsed linear score. Pairs such as `{ formula_checked, solver_crosschecked }` and `{ formula_checked, proof_replayed }` are explicitly incomparable (`areEvidenceSetsIncomparable`).

`applyCrossAxisCaps` enforces three soundness-preserving dependency caps and one global invalidation rule:

1. **Unconditional contradiction invalidation:** Any `contradiction_observed` fact on any axis clears all 7 axes and fails every policy with `contradiction-invalidated`.
2. **Functional cap:** `functional` requires non-empty `cf`, `spatial`, `temporal`, and `syscalls`.
3. **Constant-time cap:** `ct_timing` requires non-empty `cf`.
4. **Secret-erasure cap:** `secret_erasure` requires non-empty `spatial`.

## 4. Assumption Taxonomy (`assumption_ledger`)

Every `zerolang-proof-receipt-v2` carries an HMAC-sealed `assumption_ledger` partitioning unattested premises into four categories:

| Category | Example IDs | Meaning |
|---|---|---|
| `model_exclusion` | `speculation_unmodeled` | Behaviors outside architectural ISA semantics (e.g. transient execution). |
| `platform` | `wasm_host_jit_unverified`, `wasm_host_memory_model_unverified` | Host runtime lowering or shared-memory ordering assumptions. |
| `hardware_timing` | `cpu_timing_mode_unattested`, `wasm_host_jit_erasure_unverified` | Hardware constant-time mode (`DOITM` / `FEAT_DIT`) or host JIT timing preservation not attested at runtime. |
| `fp_env` | `fp_env_default_rne_unattested` | Caller `MXCSR`/`FPCR` rounding and FTZ/DAZ environment assumptions for IEEE-754 proofs. |

## 5. Deployable Conjunction Policies

`evaluateAssurancePolicy` (`src/verify/assurance-policy.ts`) implements three policies:

- **`local-replay`**: Requires `cf` (`static_decoded`, `dual_decoder_checked`, `cfg_closed`), `spatial` (`spatial_checked`), `syscalls` (`syscall_bounded`); forbids `local_self_signed` and `unverified_execution`. Permits local self-pinned or PATH solvers for developer replay.
- **`conditional-release`**: Adds `temporal` (`temporal_checked`); forbids `unpinned_path`, `local_self_signed`, `waived`, `native_threads_unmodeled`, and `unverified_execution`. Permits `local_self_pinned` solvers and unattested hardware timing modes when explicitly disclosed in `assumption_ledger`.
- **`deployed-execution`**: Forbids `unpinned_path`, `local_self_pinned`, `local_self_signed`, `waived`, `native_threads_unmodeled`, and `unverified_execution`. Requires `formula_checked` paired with either `solver_crosschecked` or `proof_replayed` for functional claims, and requires `hardware_mode_attested` (forbidding `cpu_timing_mode_unattested`) when constant-time timing is required.

## 6. Grounded Instantiations (3 Catalog Routines + 1 Whole Image)

Every definition above is instantiated below against checked-in repository artifacts validated by `test/assurance-model-doc.test.ts`:

1. **`catalog/crypto/ct_is_zero@0.0.0/x86_64`** (`linux-x86_64`, `zerolang-leaf-v1`, `self_verified`)
   - `bundle_digest`: `sha256:2e4b1aaec353e19b89ec716b8e044de56a362239355763833cc1eddd8df9ac1e`
   - `code_sha256`: `sha256:42cc45c1a1547713de0951d0b3035fe9bed09ded764cbb7feb752d6073ea9d67`
   - Instantiates `State_x86_64` with secret scalar input, `ct_timing` + `secret_erasure` axes, and `assumption_ledger` entries `speculation_unmodeled` (`model_exclusion`) and `cpu_timing_mode_unattested` (`hardware_timing`).
2. **`catalog/core/memchr@0.0.0/x86_64`** (`linux-x86_64`, `zerolang-leaf-v1`, `self_verified`)
   - `bundle_digest`: `sha256:32f8c9cfdba5a8ed95ff49ab993cea5a145898372da17466b507c2b464dde5d4`
   - `code_sha256`: `sha256:9c9e403ef2c45e8f1fda3e06ca81944a683ab0c701aa7c769d6aa31fc2439fbf`
   - Instantiates `State_x86_64` bounded-loop memory scanning across `cf`, `spatial`, `temporal`, `syscalls`, and `functional` axes.
3. **`catalog/wasm/is_leap_year@0.0.0/wasm32`** (`wasm32-core`, `zerolang-wasm32-leaf-v1`, `self_verified`)
   - `bundle_digest`: `sha256:715fa07008555a2bf3b832b1ac96e7e7ce8234a71925afd3a0dbff187035217b`
   - `code_sha256`: `sha256:51f400f088da0745ecf9c53bfc988e10a1e3af1ca8d468c4a3401e1c1428e48d`
   - Instantiates `State_wasm` with `assumption_ledger` entries `speculation_unmodeled` (`model_exclusion`) and `wasm_host_jit_unverified` (`platform`).
4. **Whole-image ELF64 static PIE with CET envelope (`elf64-pie-cet`)**
   - Pinned startup envelope: `PIE_CET_ENVELOPE_SHA256` (`sha256:6e2f047b0780dcbfce2bf120f7ed40868669f12d227ae0705ac934929d5c37fb`, defined in `src/verify/elf.ts`).
   - Instantiates whole-image `verifyElf` composition: pinned startup envelope + verified authored ranges + `verifyAllocLiveness` temporal gate + honest marker-only CET reporting (`cet_marker_present` / `cet_runtime_enforced: "unverified"`).
