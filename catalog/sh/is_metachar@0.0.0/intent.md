# sh/is_metachar@0.0.0

Return `1` if byte `ch` (`0..255`) is a POSIX §3.219 shell metacharacter (`| & ; < > ( ) SP HTAB LF`), else `0`.

Pure, straight-line, zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
