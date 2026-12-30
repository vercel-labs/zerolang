# b58/bech32_is_hrp_char@0.0.0

Returns `1` iff byte `ch` is a valid BIP-173 Bech32 human-readable-part (HRP) character (`33 <= ch <= 126`, printable non-space ASCII `!..~`), else `0`.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
