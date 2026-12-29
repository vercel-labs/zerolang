# buf/bitset_popcount@0.0.0

## x86_64

Count the total number of set (`1`) bits across byte-addressed bitset `[buf, buf + len)` using a branchless SWAR byte popcount loop.

- ABI: `rdi = buf`, `rsi = len` -> `rax = bit_count` (`0..len*8`).

## arm64

Count the total number of set (`1`) bits across byte-addressed bitset `[buf, buf + len)` using a branchless SWAR byte popcount loop.

- ABI: `x0 = buf`, `x1 = len` -> `x0 = bit_count` (`0..len*8`).

## wasm32

Count the total number of set (`1`) bits across byte-addressed bitset `[buf, buf + len)`.

- Export: `bitset_popcount` with signature `(i32 buf, i32 len) -> i32 bits` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `buf/bitset_popcount@0.0.0`.
