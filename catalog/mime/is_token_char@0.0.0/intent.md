# mime/is_token_char@0.0.0

Return `1` if byte `ch` (`0..255`) is a valid RFC 2045 §5.1 MIME `token` character (printable US-ASCII `0x21..0x7E` excluding `tspecials` `()<>@,;:\"/[]?=`), else `0`.

- Pure, straight-line, zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
