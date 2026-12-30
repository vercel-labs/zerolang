# mime/is_bcharsnospace@0.0.0

Return `1` if byte `ch` (`0..255`) is an RFC 2046 §5.1.1 multipart boundary `bcharsnospace` character (`DIGIT / ALPHA / "'" / "(" / ")" / "+" / "_" / "," / "-" / "." / "/" / ":" / "=" / "?"`), else `0`.

- Pure, straight-line, zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
