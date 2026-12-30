# sql/is_kw_null@0.0.0

Return `1` if `[buf, buf + len)` (`len >= 4`) begins with the ASCII case-insensitive ANSI SQL keyword `"NULL"` at a word boundary (`len == 4` or `buf[4]` is not in `[A-Za-z0-9_$]`), else `0`.
