# mem/be64_load@0.0.0

## x86_64

Decode an unaligned 64-bit big-endian unsigned integer from the first 8 bytes of `[buf, buf + len)`, returning `0` if `len < 8`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = value` (`0` when `len < 8`).

## arm64

Decode an unaligned 64-bit big-endian unsigned integer from the first 8 bytes of `[buf, buf + len)`, returning `0` if `len < 8`.

- ABI: `x0 = buf`, `x1 = len` -> `x0 = value` (`0` when `len < 8`).

## wasm32

Decode an unaligned 64-bit big-endian unsigned integer from the first 8 bytes of `[buf, buf + len)`, returning `0` if `len < 8`.

- Export: `be64_load` with signature `(i32 buf, i32 len) -> i64 value` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `mem/be64_load@0.0.0`.
