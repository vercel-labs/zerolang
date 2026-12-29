# mem/memrchr@0.0.0

## x86_64

Return the 0-based byte index of the last occurrence of `needle` (`dl`) in `[buf, buf + len)`, or `-1` if `needle` does not occur.

- ABI: `rdi = buf`, `rsi = len`, `rdx = needle (u8)` -> `rax = index (-1 | 0..len-1)`.

## arm64

Return the 0-based byte index of the last occurrence of `needle` (`w2[7:0]`) in `[buf, buf + len)`, or `-1` if `needle` does not occur.

- ABI: `x0 = buf`, `x1 = len`, `x2 = needle (u8)` -> `x0 = index (-1 | 0..len-1)`.

## wasm32

Scan `[buf, buf + len)` from right to left for the last byte equal to `(uint8_t)needle`, returning its 0-based index or `-1` if absent.

- Export: `memrchr` with signature `(i32 buf, i32 len, i32 needle) -> i32 index` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `mem/memrchr@0.0.0`.
