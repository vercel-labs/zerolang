# b58/bech32_is_valid_sep_pos@0.0.0

Validates a BIP-173 Bech32 separator `'1'` index `sep` within a string of `total_len` bytes: returns `1` iff `1 <= sep`, `total_len <= 90`, and `sep + 7 <= total_len` (non-empty HRP and at least 6 checksum characters), else `0`.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
