# buf/u64_max@0.0.0

## x86_64

Return the maximum unsigned 64-bit integer across `[arr, arr + count*8)`, or `0` when `count == 0`.

- ABI: `rdi = arr` (8-byte aligned), `rsi = count` -> `rax = max_val`.

## arm64

Return the maximum unsigned 64-bit integer across `[arr, arr + count*8)`, or `0` when `count == 0`.

- ABI: `x0 = arr` (8-byte aligned), `x1 = count` -> `x0 = max_val`.

## wasm32

Return the maximum unsigned 64-bit integer across `count` little-endian `u64` elements starting at `arr` in linear memory, or `0` when `count == 0`.

- Export: `u64_max` with signature `(i32 arr, i32 count) -> i64 max_val` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: accepts any in-bounds range `[arr, arr + count*8)` within the 65536-byte linear memory page with `count <= 4096`. If `count > 4096` or `arr + count*8 > 65536` (including 32-bit wrap), returns `0` without reading out of bounds.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `buf/u64_max@0.0.0`.
