# imap/is_crlf_end@0.0.0

Detect trailing CRLF line terminator.

Returns `1` iff `len >= 2` and `buf[len - 2] == '\r'` (`0x0d`) and `buf[len - 1] == '\n'` (`0x0a`), else `0`.

## wasm32

Return `1` if `len >= 2` and `buf[len-2..len] == "\r\n"`, else `0`.

- ABI: `(buf: i32, len: i32) -> result: i32`.
