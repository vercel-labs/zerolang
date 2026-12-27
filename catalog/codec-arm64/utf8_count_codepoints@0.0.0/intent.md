# codec-arm64/utf8_count_codepoints@0.0.0

Counts UTF-8 codepoint start bytes (`(b & 0xc0) != 0x80`) across `buf[0..len)` (`len <= 4096`), returning `0..4096`.

- 0 stack bytes, 0 callee-saved registers modified, table-free.
