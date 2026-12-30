# imap/pop3_status_kind@0.0.0

Classify RFC 1939 POP3 response status indicator.

Returns `1` for `+OK` (exact or followed by space/CR/LF), `2` for `-ERR` (exact or followed by space/CR/LF), else `0`.

## wasm32

Classify POP3 response: `1="+OK" (+end/SP/CR/LF)`, `2="-ERR" (+end/SP/CR/LF)`, else `0`.

- ABI: `(buf: i32, len: i32) -> result: i32`.
