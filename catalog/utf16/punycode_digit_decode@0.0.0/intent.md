# utf16/punycode_digit_decode@0.0.0

## x86_64

Decode an RFC 3492 Punycode base-36 digit (`a..z`/`A..Z` -> `0..25`, `0..9` -> `26..35`), returning `-1` for all other bytes.

- ABI: `rdi = ch` (`0..255`) -> `rax = val` (`-1 | 0..35`).

## arm64

- ABI: `x0 = ch` (`0..255`) -> `x0 = val` (`-1 | 0..35`).

## wasm32

- ABI: `(ch: i32) -> val: i32` (`-1 | 0..35`).
