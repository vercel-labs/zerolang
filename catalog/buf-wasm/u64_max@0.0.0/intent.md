# buf-wasm/u64_max@0.0.0

Return the maximum unsigned 64-bit integer across `count` little-endian `u64` elements at `arr`, or `0` when `count == 0`.

- Export: `u64_max` with signature `(i32 arr, i32 count) -> i64 max_val` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `buf/u64_max@0.0.0`.
