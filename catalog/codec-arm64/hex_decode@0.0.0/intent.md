# codec-arm64/hex_decode@0.0.0

Decodes `out_len * 2` ASCII hexadecimal characters (case-insensitive `0-9`, `a-f`, `A-F`) from `src` into disjoint writable `dst[0..out_len)` (`out_len <= 2048`), returning `out_len` on success or `-22` (`-EINVAL`) on any non-hex character.

- 0 stack bytes, 0 callee-saved registers modified, table-free.
