# sql/is_line_comment_start@0.0.0

Return `1` if `len >= 2` and `[buf, buf + 2)` starts with the ANSI SQL single-line comment prefix `"--"` (`0x2d 0x2d`), else `0`.
