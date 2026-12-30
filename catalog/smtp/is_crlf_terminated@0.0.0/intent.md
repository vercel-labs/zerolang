# smtp/is_crlf_terminated@0.0.0

Return `1` if `len >= 2` and the final two bytes `[buf + len - 2, buf + len)` are the RFC 5321 §2.3.8 CRLF line terminator `"\r\n"` (`0x0d 0x0a`), else `0`.
