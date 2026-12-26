# math-arm64/isqrt_u32@0.0.0

## Behavior

Compute exact integer square root `floor(sqrt(n))` (`0..65535`) of unsigned 32-bit `n` (`w0`) via 16-iteration binary restoring square root (zero division, zero floating point).

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `w0 = n` -> `x0 = root (0..65535)`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 268 bytes (zerolang-neon-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `math/isqrt_u32@0.0.0`.
