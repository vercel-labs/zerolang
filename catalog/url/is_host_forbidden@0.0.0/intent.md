# url/is_host_forbidden@0.0.0

Return `1` if byte `ch` (`0..255`) is a WHATWG URL Standard §1.3 forbidden host code point (`NUL`, `TAB`, `LF`, `CR`, `SPACE`, `#`, `/`, `:`, `<`, `>`, `?`, `@`, `[`, `\`, `]`, `^`, `|`), else `0`.

- Pure, straight-line, zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
