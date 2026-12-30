# utf16/units_for_scalar@0.0.0

## x86_64

Return the RFC 2781 UTF-16 code unit count for Unicode scalar value `cp` (`u32`): `1` for BMP scalars (`0..0xd7ff`, `0xe000..0xffff`), `2` for supplementary (`0x10000..0x10ffff`), or `0` for surrogates and out-of-range values.

- ABI: `rdi = cp` (`u32`) -> `rax = units` (`0..2`).
- Edge cases: `0x41`->`1`; `0xd800`->`0`; `0xffff`->`1`; `0x1f600`->`2`; `0x10ffff`->`2`; `0x110000`->`0`.

## arm64

Return the RFC 2781 UTF-16 code unit count for Unicode scalar value `cp` (`u32`): `1` for BMP scalars (`0..0xd7ff`, `0xe000..0xffff`), `2` for supplementary (`0x10000..0x10ffff`), or `0` for surrogates and out-of-range values.

- ABI: `x0 = cp` (`u32`) -> `x0 = units` (`0..2`).
- Edge cases: `0x41`->`1`; `0xd800`->`0`; `0xffff`->`1`; `0x1f600`->`2`; `0x10ffff`->`2`; `0x110000`->`0`.

## wasm32

Return the RFC 2781 UTF-16 code unit count for Unicode scalar value `cp`: `1` for BMP, `2` for supplementary, `0` for surrogates or `> 0x10ffff`.

- ABI: `(cp: i32) -> units: i32` (`0..2`).
