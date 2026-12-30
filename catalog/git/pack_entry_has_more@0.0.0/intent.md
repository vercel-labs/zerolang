# git/pack_entry_has_more@0.0.0

Extracts the MSB continuation bit `(b0 >> 7) & 1` (`0 | 1`) from a Git packfile variable-length object entry header byte (`0..255`).

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
