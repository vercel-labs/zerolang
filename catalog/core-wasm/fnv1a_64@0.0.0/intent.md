# core-wasm/fnv1a_64@0.0.0

Computes the seeded 64-bit FNV-1a hash (`prime = 0x00000100000001b3`) over `[buf, buf + len)` starting from `seed`.

- Export: `fnv1a_64` with signature `(i32 buf, i32 len, i64 seed) -> i64 hash` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `core/fnv1a_64@0.0.0`.
