# b58/is_char@0.0.0

## x86_64

Return `1` if byte `ch` (`0..255`) is in the Bitcoin Base58 alphabet (`[1-9A-HJ-NP-Za-km-z]`, excluding `0`, `I`, `O`, `l`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `'1'`, `'9'`, `'A'`, `'H'`, `'J'`, `'N'`, `'P'`, `'Z'`, `'a'`, `'k'`, `'m'`, `'z'` -> `1`; `'0'`, `'I'`, `'O'`, `'l'`, `'+'` -> `0`.

## arm64

Return `1` if byte `ch` (`0..255`) is in the Bitcoin Base58 alphabet (`[1-9A-HJ-NP-Za-km-z]`, excluding `0`, `I`, `O`, `l`), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `'1'`, `'9'`, `'A'`, `'H'`, `'J'`, `'N'`, `'P'`, `'Z'`, `'a'`, `'k'`, `'m'`, `'z'` -> `1`; `'0'`, `'I'`, `'O'`, `'l'`, `'+'` -> `0`.
