# core-wasm/sort_u64@0.0.0

Sorts `count` unsigned 64-bit little-endian integers at `arr` in place in ascending unsigned order, returning `0` on success or `-1` on out-of-bounds inputs.

- Export: `sort_u64` with signature `(i32 arr, i32 count) -> i32 status` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any in-bounds `[arr, arr + count*8)` within the 65536-byte linear memory page with `count <= 4096`. If `count > 4096` or `arr + count*8 > 65536` (including wrap), performs zero writes and fails closed with `-1`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `core/sort_u64@0.0.0`.
