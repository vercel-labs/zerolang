# imap/telnet_is_iac_cmd@0.0.0

Detect RFC 854 Telnet IAC command prefix.

Checks whether `buf[0..len)` is at least 2 bytes, starts with IAC (`0xff`), and has standard Telnet command byte `buf[1]` in `0xf0..0xff` (`SE..IAC`).

## wasm32

Return `1` if `len >= 2`, `buf[0] == 0xff`, and `buf[1] >= 0xf0`, else `0`.

- ABI: `(buf: i32, len: i32) -> result: i32`.
