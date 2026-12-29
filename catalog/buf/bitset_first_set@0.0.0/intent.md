# buf/bitset_first_set@0.0.0

## x86_64

Return the 0-based LSB-first bit index of the first `1` bit in byte-addressed bitset `[buf, buf + len)`, or `-1` if all bits are zero.

- ABI: `rdi = buf`, `rsi = len` -> `rax = bit_index (-1 | 0..len*8-1)`.

## arm64

Return the 0-based LSB-first bit index of the first `1` bit in byte-addressed bitset `[buf, buf + len)`, or `-1` if all bits are zero.

- ABI: `x0 = buf`, `x1 = len` -> `x0 = bit_index (-1 | 0..len*8-1)`.

## wasm32

Return the 0-based LSB-first bit index of the first `1` bit in byte-addressed bitset `[buf, buf + len)`, or `-1` if all bits are zero.

- Export: `bitset_first_set` with signature `(i32 buf, i32 len) -> i32 bit_index` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `buf/bitset_first_set@0.0.0`.
