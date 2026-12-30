# utf16/encode_surrogate_pair@0.0.0

## x86_64

Encode a supplementary Unicode scalar value (`0x10000..0x10ffff`) into a packed UTF-16 surrogate pair `(lo << 16) | hi`, or return `0` if `cp` is not supplementary.

- ABI: `rdi = cp` (`u32`) -> `rax = pair` (`0..0xffffffff`).

## arm64

Encode a supplementary Unicode scalar value (`0x10000..0x10ffff`) into a packed UTF-16 surrogate pair `(lo << 16) | hi`, or return `0` if `cp` is not supplementary.

- ABI: `x0 = cp` (`u32`) -> `x0 = pair` (`0..0xffffffff`).

## wasm32

Encode a supplementary Unicode scalar value (`0x10000..0x10ffff`) into a packed UTF-16 surrogate pair `(lo << 16) | hi`, or return `0` if `cp` is not supplementary.

- ABI: `(cp: i32) -> pair: i32` (`0..0xffffffff`).
