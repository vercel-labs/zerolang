# math/isqrt_u32@0.0.0

## x86_64

Compute exact integer square root `floor(sqrt(n))` (`0..65535`) of unsigned 32-bit `n` via 16-iteration binary restoring square root (zero division, zero floating point).

## arm64

## Behavior

Compute exact integer square root `floor(sqrt(n))` (`0..65535`) of unsigned 32-bit `n` (`w0`) via 16-iteration binary restoring square root (zero division, zero floating point).

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `w0 = n` -> `x0 = root (0..65535)`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 268 bytes (zerolang-neon-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `math/isqrt_u32@0.0.0`.

## wasm32

Compute exact integer square root `floor(sqrt(n))` (`0..65535`) of unsigned 32-bit `n` via 16-iteration binary restoring square root.

- Export: `isqrt_u32` with signature `(i32 n) -> i32 root` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Pure scalar routine, no memory accesses.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `math/isqrt_u32@0.0.0`.
