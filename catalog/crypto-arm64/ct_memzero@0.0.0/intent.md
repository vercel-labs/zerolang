# crypto-arm64/ct_memzero@0.0.0

## Behavior

Constant-time secret-memory scrubbing routine that overwrites `[buf, buf + len)` (`x0`, `x1`) with zero bytes and returns `len` in `x0`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf` (readwrite), `x1 = len` -> `x0 = len`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 36 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `crypto/ct_memzero@0.0.0`.
