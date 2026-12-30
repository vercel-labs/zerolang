# b58/bech32_polymod_step@0.0.0

Advances a BIP-173 / BIP-350 30-bit Bech32 BCH checksum `chk` by one 5-bit symbol `val` (`b = (chk >> 25) & 0x1f`, `c = ((chk & 0x1ffffff) << 5) ^ (val & 0x1f)`, XORing generators `0x3b6a57b2`, `0x26508e6d`, `0x1ea119fa`, `0x3d4233dd`, `0x2a1462b3` for set bits `0..4` of `b`).

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
