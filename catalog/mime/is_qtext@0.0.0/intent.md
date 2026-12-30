# mime/is_qtext@0.0.0

Return `1` if byte `ch` (`0..255`) is an RFC 5322 §3.2.4 `qtext` byte (printable US-ASCII `0x21..0x7E` excluding `"` `0x22` and `\` `0x5C`), else `0`.

- Pure, straight-line, zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
