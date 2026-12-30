# utf16/decode_surrogate_pair@0.0.0

## x86_64

Decode an RFC 2781 UTF-16 surrogate pair `(hi, lo)` to its Unicode scalar value (`0x10000..0x10ffff`), returning `-1` if either code unit is not a valid high/low surrogate.

- ABI: `rdi = hi`, `rsi = lo` (`0..65535`) -> `rax = cp` (`-1 | 0x10000..0x10ffff`).
- Edge cases: `(0xd800, 0xdc00)`->`0x10000`; `(0xd83d, 0xde00)`->`0x1f600`; `(0xdbff, 0xdfff)`->`0x10ffff`; swapped or non-surrogate -> `-1`.

## arm64

Decode an RFC 2781 UTF-16 surrogate pair `(hi, lo)` to its Unicode scalar value (`0x10000..0x10ffff`), returning `-1` if either code unit is not a valid high/low surrogate.

- ABI: `x0 = hi`, `x1 = lo` (`0..65535`) -> `x0 = cp` (`-1 | 0x10000..0x10ffff`).
- Edge cases: `(0xd800, 0xdc00)`->`0x10000`; `(0xd83d, 0xde00)`->`0x1f600`; `(0xdbff, 0xdfff)`->`0x10ffff`; swapped or non-surrogate -> `-1`.

## wasm32

Decode an RFC 2781 UTF-16 surrogate pair `(hi, lo)` to its Unicode scalar value (`0x10000..0x10ffff`), returning `-1` on invalid surrogates.

- ABI: `(hi: i32, lo: i32) -> cp: i32` (`-1 | 0x10000..0x10ffff`).
