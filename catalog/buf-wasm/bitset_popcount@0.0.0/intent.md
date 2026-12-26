# buf-wasm/bitset_popcount@0.0.0

Count the total number of set (`1`) bits across byte-addressed bitset `[buf, buf + len)`.

- Export: `bitset_popcount` with signature `(i32 buf, i32 len) -> i32 bits` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `buf/bitset_popcount@0.0.0`.
