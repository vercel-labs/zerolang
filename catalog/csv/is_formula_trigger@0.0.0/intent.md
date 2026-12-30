# csv/is_formula_trigger@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) is an OWASP CSV formula-injection trigger leading byte (`'='` `0x3D`, `'+'` `0x2B`, `'-'` `0x2D`, `'@'` `0x40`, HTAB `0x09`, or CR `0x0D`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = is_trigger` (`0 | 1`).

## arm64

Return `1` iff `ch` is `'='`, `'+'`, `'-'`, `'@'`, HTAB, or CR, else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = is_trigger` (`0 | 1`).

## wasm32

Return `1` iff `ch` is `'='`, `'+'`, `'-'`, `'@'`, HTAB, or CR, else `0`.
