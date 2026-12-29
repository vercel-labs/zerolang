# imap-arm64/is_crlf_end@0.0.0

Detect trailing CRLF line terminator.

Returns `1` iff `len >= 2` and `buf[len - 2] == '\r'` (`0x0d`) and `buf[len - 1] == '\n'` (`0x0a`), else `0`.
