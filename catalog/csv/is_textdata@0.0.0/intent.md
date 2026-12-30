# csv/is_textdata@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) is an RFC 4180 §2 `TEXTDATA` byte (`0x20..0x21`, `0x23..0x2B`, `0x2D..0x7E` — printable ASCII excluding `'"'` `0x22` and `','` `0x2C`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = valid` (`0 | 1`).

## arm64

Return `1` iff `ch` (`0..255`) is RFC 4180 `TEXTDATA`, else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = valid` (`0 | 1`).

## wasm32

Return `1` iff `ch` (`0..255`) is RFC 4180 `TEXTDATA`, else `0`.
