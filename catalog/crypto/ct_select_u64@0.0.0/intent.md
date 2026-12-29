# crypto/ct_select_u64@0.0.0

## x86_64

Branchless constant-time 64-bit conditional selection (`cond != 0 ? a : b`).

- Signature: `(rdi = cond, rsi = a, rdx = b) -> rax = selected`
- Constant-time model: `x86_64-doitm-v1` (uses `neg`/`sbb` mask, zero branches, erases `rcx` and flags before `ret`).

## arm64

## Behavior

Branchless constant-time 64-bit conditional selection (`cond != 0 ? a : b`) using AArch64 `csel`, erasing secret inputs and flags before `ret`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = cond`, `x1 = a`, `x2 = b` -> `x0 = selected`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 24 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `crypto/ct_select_u64@0.0.0`.

## wasm32

Branchless constant-time 64-bit conditional selection (`cond != 0 ? a : b`) using WebAssembly `select`.

- Export: `ct_select_u64` with signature `(i64 cond, i64 a, i64 b) -> i64 selected` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Pure scalar routine, no memory accesses.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `crypto/ct_select_u64@0.0.0`.
