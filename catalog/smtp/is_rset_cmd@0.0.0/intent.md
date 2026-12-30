# smtp/is_rset_cmd@0.0.0

Return `1` if `[buf, buf + len)` (`len >= 4`) begins with the ASCII case-insensitive RFC 5321 §4.1.1.5 `"RSET"` command verb followed by end-of-buffer or CR (`0x0d`), else `0`.
