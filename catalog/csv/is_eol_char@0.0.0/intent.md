# csv/is_eol_char@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) is an RFC 4180 record line-ending byte (`CR` `0x0D` or `LF` `0x0A`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = is_eol` (`0 | 1`).

## arm64

Return `1` iff `ch` is `CR` (`0x0D`) or `LF` (`0x0A`), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = is_eol` (`0 | 1`).

## wasm32

Return `1` iff `ch` is `CR` (`0x0D`) or `LF` (`0x0A`), else `0`.
