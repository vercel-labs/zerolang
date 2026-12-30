# b58/base58_max_encoded_len@0.0.0

Computes a tight upper bound `((byte_len * 353) >> 8) + 1` on the Base58 encoded ASCII length for `byte_len <= 65536` input bytes (`353/256 = 1.3789 >= log_58(256)`), returning `0` if `byte_len > 65536`.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
