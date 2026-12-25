# core-arm64/adler32@0.0.0

## Behavior

Computes the RFC 1950 Adler-32 checksum (modulus `65521`) over `buf[0 .. len-1]` (`x0`, `x1`) starting from `seed` (`w2`), returning the 32-bit checksum zero-extended in `x0`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len`, `w2 = seed` -> `x0 = adler` (`0..0xffffffff`).
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 116 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/adler32@0.0.0`.
