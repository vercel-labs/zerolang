# fmt/printf_flag_mask@0.0.0

## x86_64

Classify a `printf` format flag byte (`0..255`) into a single-bit flag mask: `'-'`->`1`, `'+'`->`2`, `' '`->`4`, `'#'`->`8`, `'0'`->`16`, else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = mask` (`0..16`).
- Edge cases: `'-'`->`1`; `'+'`->`2`; `' '`->`4`; `'#'`->`8`; `'0'`->`16`; `'1'`, `'d'`, `0`->`0`.

## arm64

Classify a `printf` format flag byte (`0..255`) into a single-bit flag mask: `'-'`->`1`, `'+'`->`2`, `' '`->`4`, `'#'`->`8`, `'0'`->`16`, else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = mask` (`0..16`).
- Edge cases: `'-'`->`1`; `'+'`->`2`; `' '`->`4`; `'#'`->`8`; `'0'`->`16`; `'1'`, `'d'`, `0`->`0`.

## wasm32

Classify a `printf` format flag byte (`0..255`) into a single-bit flag mask: `'-'`->`1`, `'+'`->`2`, `' '`->`4`, `'#'`->`8`, `'0'`->`16`, else `0`.

- ABI: `(ch: i32) -> mask: i32` (`0..16`).
- Edge cases: `'-'`->`1`; `'+'`->`2`; `' '`->`4`; `'#'`->`8`; `'0'`->`16`; `'1'`, `'d'`, `0`->`0`.
