# jwt/encoded_len@0.0.0

Compute the exact unpadded RFC 4648 §5 / RFC 7515 Base64URL encoded length for `raw_len` bytes (`0..max_input_bytes`): `floor((raw_len * 4 + 2) / 3)`.

- Examples: `0` -> `0`, `1` -> `2`, `2` -> `3`, `3` -> `4`, `32` -> `43` (SHA-256 signature).

Pure, straight-line, branch-free, zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
