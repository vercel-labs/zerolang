# ssh/bool_read@0.0.0

Decode a single-byte RFC 4251 §5 SSH `boolean` from `[buf, buf + len)` (`len >= 1`): returns `0` if `buf[0] == 0`, `1` if `buf[0] != 0` (any non-zero octet is TRUE per RFC 4251), or `-1` if `len == 0`.
