# b58/decode_char@0.0.0

## x86_64

Decode a Bitcoin Base58 ASCII character `ch` (`0..255`) to its digit value `0..57`, or return `-1` if invalid.

- ABI: `rdi = ch` (`0..255`) -> `rax = val` (`-1` or `0..57`).
- Edge cases: `'1'`->`0`, `'9'`->`8`, `'A'`->`9`, `'H'`->`16`, `'J'`->`17`, `'N'`->`21`, `'P'`->`22`, `'Z'`->`32`, `'a'`->`33`, `'k'`->`43`, `'m'`->`44`, `'z'`->`57`; `'0'`, `'I'`, `'O'`, `'l'` -> `-1`.

## arm64

Decode a Bitcoin Base58 ASCII character `ch` (`0..255`) to its digit value `0..57`, or return `-1` if invalid.

- ABI: `x0 = ch` (`0..255`) -> `x0 = val` (`-1` or `0..57`).
- Edge cases: `'1'`->`0`, `'9'`->`8`, `'A'`->`9`, `'H'`->`16`, `'J'`->`17`, `'N'`->`21`, `'P'`->`22`, `'Z'`->`32`, `'a'`->`33`, `'k'`->`43`, `'m'`->`44`, `'z'`->`57`; `'0'`, `'I'`, `'O'`, `'l'` -> `-1`.
