# crypto/ct_is_zero@0.0.0

## x86_64

Constant-time check whether every byte in secret buffer `[buf, buf + len)` is zero.

- Signature: `(rdi = buf, rsi = len) -> rax = 0 | 1`
- Constant-time model: `x86_64-doitm-v1` (zero secret-dependent branches; erases `r8`, `r10`, and flags before `ret`).

## arm64

## Behavior

Branchless constant-time check whether every byte in secret buffer `[buf, buf + len)` (`x0`, `x1`) is zero, returning `1` if all zero or `0` otherwise while erasing secret scratch registers and flags before `ret`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len` -> `x0 = 0 | 1`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 64 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `crypto/ct_is_zero@0.0.0`.

## wasm32

Branchless constant-time check whether every byte in `[buf, buf + len)` is zero, returning `1` if all zero else `0`.

- Export: `ct_is_zero` with signature `(i32 buf, i32 len) -> i32 is_zero` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `crypto/ct_is_zero@0.0.0`.
