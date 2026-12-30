# smtp/is_ehlo_verb@0.0.0

Return `1` if `[buf, buf + len)` (`len >= 4`) begins with the ASCII case-insensitive RFC 5321 §4.1.1.1 `"EHLO"` command verb followed by end-of-buffer, SP (`0x20`), or CR (`0x0d`), else `0`.
