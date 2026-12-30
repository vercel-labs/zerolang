# gql/is_ignored_char@0.0.0

Return `1` if byte `ch` (`0..255`) is a GraphQL §2.1.7 ASCII ignored byte (`SP 0x20`, `HTAB 0x09`, `LF 0x0a`, `CR 0x0d`, or insignificant comma `',' 0x2c`), else `0`.

Pure, straight-line, zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
