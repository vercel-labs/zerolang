# sort/is_sorted_u8@0.0.0

## x86_64

Return `1` if the unsigned bytes in `[buf, buf + len)` are sorted in non-decreasing order (`buf[i] <= buf[i+1]`), else `0`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = 0 | 1`.

## arm64

Return `1` if the unsigned bytes in `[buf, buf + len)` are sorted in non-decreasing order (`buf[i] <= buf[i+1]`), else `0`.

- ABI: `x0 = buf`, `x1 = len` -> `x0 = 0 | 1`.

## wasm32

Return `1` if the unsigned bytes in `[buf, buf + len)` are sorted in non-decreasing order (`buf[i] <= buf[i+1]`), else `0`.

- Export: `is_sorted_u8` with signature `(i32 buf, i32 len) -> i32 sorted` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `sort/is_sorted_u8@0.0.0`.
