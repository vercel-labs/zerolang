# sql/is_block_comment_start@0.0.0

Return `1` if `len >= 2` and `[buf, buf + 2)` starts with the ANSI SQL block comment prefix `"/*"` (`0x2f 0x2a`), else `0`.
