# xml/escaped_len@0.0.0

Compute the exact byte length of `[buf, buf + len)` after XML 1.0 escaping (`'<'` and `'>'` -> 4 bytes, `'&'` -> 5 bytes, `'\"'` and `'\''` -> 6 bytes, all other bytes -> 1 byte).
