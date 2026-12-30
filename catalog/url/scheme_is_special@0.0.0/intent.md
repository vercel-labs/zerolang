# url/scheme_is_special@0.0.0

Classify an ASCII case-insensitive URI scheme `[scheme, scheme + len)` against the WHATWG URL Standard §4.3 special-scheme table:

- `"http"` -> `1`
- `"https"` -> `2`
- `"ws"` -> `3`
- `"wss"` -> `4`
- `"ftp"` -> `5`
- `"file"` -> `6`
- any other scheme -> `0`

Pure, straight-line, zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
