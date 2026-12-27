# utf8-arm64/is_valid_scalar@0.0.0

Checks whether an unsigned 32-bit code point is a valid Unicode scalar value (`0x0000..0xd7ff` or `0xe000..0x10ffff`, excluding UTF-16 surrogates `0xd800..0xdfff` and values above `0x10ffff`), returning `1` if valid and `0` otherwise.

- Straight-line, zero stack bytes, zero callee-saved registers modified.
- Pure register-only routine with no memory accesses.
