# crypto/ct_memzero@0.0.0

## x86_64

Constant-time secret-memory scrubbing routine that overwrites `[buf, buf + len)` with zero bytes.

- Signature: `(rdi = buf, rsi = len) -> rax = len`
- Constant-time model: `x86_64-doitm-v1` with Tier-2 secret memory erasure VC on `buf[0..len)`.

## arm64

## Behavior

Constant-time secret-memory scrubbing routine that overwrites `[buf, buf + len)` (`x0`, `x1`) with zero bytes and returns `len` in `x0`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf` (readwrite), `x1 = len` -> `x0 = len`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 36 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `crypto/ct_memzero@0.0.0`.

## wasm32

Constant-time secret-memory scrubbing routine that overwrites `[buf, buf + len)` with zero bytes and returns `len`.

- Export: `ct_memzero` with signature `(i32 buf, i32 len) -> i32 written` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `crypto/ct_memzero@0.0.0`.
