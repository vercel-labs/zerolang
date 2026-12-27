# math-wasm/isqrt_u32@0.0.0

Compute exact integer square root `floor(sqrt(n))` (`0..65535`) of unsigned 32-bit `n` via 16-iteration binary restoring square root.

- Export: `isqrt_u32` with signature `(i32 n) -> i32 root` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Pure scalar routine, no memory accesses.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `math/isqrt_u32@0.0.0`.
