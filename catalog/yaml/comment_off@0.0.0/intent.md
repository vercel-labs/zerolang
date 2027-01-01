# yaml/comment_off@0.0.0

Return the byte offset (`0..len - 1`) of the first unquoted YAML 1.2 §6.6 `#` comment in `[line, line + len)` (at column 0 or immediately preceded by SP/HTAB, skipping `'...'` and `"..."` with `\"` escapes), or `-1` if none.
