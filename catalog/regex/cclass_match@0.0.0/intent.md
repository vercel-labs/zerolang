# regex/cclass_match@0.0.0

## x86_64

Test whether byte `ch` (`0..255`) is a member of a 256-bit (32-byte) compiled character-class bitmap `[bitmap, bitmap + 32)`. Returns `(bitmap[ch >> 3] >> (ch & 7)) & 1`, or `0` if `ch >= 256`.

- ABI: `rdi = bitmap` (readable, 32 bytes), `rsi = ch` (`0..255`) -> `rax = matched` (`0 | 1`).

## arm64

Test whether byte `ch` (`0..255`) is a member of a 256-bit (32-byte) compiled character-class bitmap.

- ABI: `x0 = bitmap` (readable, 32 bytes), `x1 = ch` (`0..255`) -> `x0 = matched` (`0 | 1`).

## wasm32

Test whether byte `ch` (`0..255`) is a member of a 256-bit (32-byte) compiled character-class bitmap.

- ABI: `(bitmap: i32, ch: i32) -> matched: i32` (`0 | 1`).
