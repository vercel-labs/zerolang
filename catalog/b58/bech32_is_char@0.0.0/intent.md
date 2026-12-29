# b58/bech32_is_char@0.0.0

## x86_64

Return `1` if byte `ch` (`0..255`) is in the BIP-173 lowercase Bech32 data-part alphabet (`[0-9a-z]` excluding `'1'`, `'b'`, `'i'`, `'o'`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `'0'`, `'2'`, `'9'`, `'q'`, `'p'`, `'z'`, `'a'`, `'l'` -> `1`; `'1'`, `'b'`, `'i'`, `'o'`, `'Q'` -> `0`.

## arm64

Return `1` if byte `ch` (`0..255`) is in the BIP-173 lowercase Bech32 data-part alphabet (`[0-9a-z]` excluding `'1'`, `'b'`, `'i'`, `'o'`), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `'0'`, `'2'`, `'9'`, `'q'`, `'p'`, `'z'`, `'a'`, `'l'` -> `1`; `'1'`, `'b'`, `'i'`, `'o'`, `'Q'` -> `0`.
