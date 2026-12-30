# imap/resp_kind@0.0.0

Classify RFC 9051 IMAP4rev2 server response line prefix.

Returns `1` for untagged server response (`* `), `2` for command continuation (`+ `), else `0`.

## wasm32

Return `1` for `"* "`, `2` for `"+ "`, else `0`.

- ABI: `(buf: i32, len: i32) -> result: i32`.
