# sql/is_kw_select@0.0.0

Return `1` if `[buf, buf + len)` (`len >= 6`) begins with the ASCII case-insensitive ANSI SQL keyword `"SELECT"` at a word boundary (`len == 6` or `buf[6]` is not in `[A-Za-z0-9_$]`), else `0`.
