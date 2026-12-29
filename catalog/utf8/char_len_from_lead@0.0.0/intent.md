# utf8/char_len_from_lead@0.0.0

## x86_64

Return the RFC 3629 §4 UTF-8 sequence byte length (`1..4`) for lead byte `lead` (`0..255`), or `0` for continuation (`0x80..0xbf`), overlong (`0xc0..0xc1`), or invalid (`0xf5..0xff`) bytes.

- ABI: `rdi = lead` (`0..255`) -> `rax = byte_len` (`0..4`).
- Edge cases: `0x00`, `0x7f` -> `1`; `0x80`, `0xc1` -> `0`; `0xc2`, `0xdf` -> `2`; `0xe0`, `0xef` -> `3`; `0xf0`, `0xf4` -> `4`; `0xf5`, `0xff` -> `0`.

## arm64

Return the RFC 3629 §4 UTF-8 sequence byte length (`1..4`) for lead byte `lead` (`0..255`), or `0` for continuation (`0x80..0xbf`), overlong (`0xc0..0xc1`), or invalid (`0xf5..0xff`) bytes.

- ABI: `x0 = lead` (`0..255`) -> `x0 = byte_len` (`0..4`).
- Edge cases: `0x00`, `0x7f` -> `1`; `0x80`, `0xc1` -> `0`; `0xc2`, `0xdf` -> `2`; `0xe0`, `0xef` -> `3`; `0xf0`, `0xf4` -> `4`; `0xf5`, `0xff` -> `0`.
