# codec-arm64/utf8_lead_len@0.0.0

Classifies an RFC 3629 UTF-8 leading byte (`0..255`), returning sequence length `1..4` for valid starts (`0x00..0x7f`, `0xc2..0xdf`, `0xe0..0xef`, `0xf0..0xf4`) or `0` for continuation, overlong (`0xc0..0xc1`), and `> U+10FFFF` (`0xf5..0xff`) bytes.

- 0 stack bytes, 0 callee-saved registers modified, table-free.
