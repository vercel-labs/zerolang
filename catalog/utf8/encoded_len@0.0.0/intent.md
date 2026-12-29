# utf8/encoded_len@0.0.0

## x86_64

Return the UTF-8 encoded byte length (`1..4`) of Unicode scalar value `cp` (`u32`), or `0` for UTF-16 surrogates (`0xd800..0xdfff`) and values `> 0x10ffff`.

- ABI: `rdi = cp` (`0..0xffffffff`) -> `rax = byte_len` (`0..4`).
- Edge cases: `0`, `0x7f` -> `1`; `0x80`, `0x7ff` -> `2`; `0x800`, `0xd7ff`, `0xe000`, `0xffff` -> `3`; `0xd800`, `0xdfff` -> `0`; `0x10000`, `0x10ffff` -> `4`; `0x110000` -> `0`.

## arm64

Return the UTF-8 encoded byte length (`1..4`) of Unicode scalar value `cp` (`u32`), or `0` for UTF-16 surrogates (`0xd800..0xdfff`) and values `> 0x10ffff`.

- ABI: `x0 = cp` (`0..0xffffffff`) -> `x0 = byte_len` (`0..4`).
- Edge cases: `0`, `0x7f` -> `1`; `0x80`, `0x7ff` -> `2`; `0x800`, `0xd7ff`, `0xe000`, `0xffff` -> `3`; `0xd800`, `0xdfff` -> `0`; `0x10000`, `0x10ffff` -> `4`; `0x110000` -> `0`.
