# png/color_depth_valid@0.0.0

## x86_64

Return `1` if `(color_type, bit_depth)` is a legal RFC 2083 §4.1.1 PNG IHDR combination (`0`: `{1,2,4,8,16}`; `3`: `{1,2,4,8}`; `2,4,6`: `{8,16}`), else `0`.

- ABI: `rdi = color_type` (`0..255`), `rsi = bit_depth` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `(0,1)`, `(0,16)`, `(2,8)`, `(3,4)`, `(6,16)` -> `1`; `(3,16)`, `(2,4)`, `(1,8)`, `(6,32)` -> `0`.

## arm64

Return `1` if `(color_type, bit_depth)` is a legal RFC 2083 §4.1.1 PNG IHDR combination (`0`: `{1,2,4,8,16}`; `3`: `{1,2,4,8}`; `2,4,6`: `{8,16}`), else `0`.

- ABI: `x0 = color_type` (`0..255`), `x1 = bit_depth` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `(0,1)`, `(0,16)`, `(2,8)`, `(3,4)`, `(6,16)` -> `1`; `(3,16)`, `(2,4)`, `(1,8)`, `(6,32)` -> `0`.
