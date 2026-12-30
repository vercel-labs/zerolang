# csv/is_tsv_escape_char@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) is a recognized TSV backslash-escape target character (`'t'` `0x74`, `'n'` `0x6E`, `'r'` `0x72`, `'\\'` `0x5C`, or `'0'` `0x30`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = is_esc` (`0 | 1`).

## arm64

Return `1` iff `ch` is `'t'`, `'n'`, `'r'`, `'\\'`, or `'0'`, else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = is_esc` (`0 | 1`).

## wasm32

Return `1` iff `ch` is `'t'`, `'n'`, `'r'`, `'\\'`, or `'0'`, else `0`.
