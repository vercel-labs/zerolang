# csv/is_delim_char@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) is a common CSV/DSV field delimiter (`','` `0x2C`, `'\t'` `0x09`, `';'` `0x3B`, or `'|'` `0x7C`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = is_delim` (`0 | 1`).

## arm64

Return `1` iff `ch` is `','`, `'\t'`, `';'`, or `'|'`, else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = is_delim` (`0 | 1`).

## wasm32

Return `1` iff `ch` is `','`, `'\t'`, `';'`, or `'|'`, else `0`.
