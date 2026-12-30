# git/pack_entry_size_lo4@0.0.0

Extracts the initial 4-bit low size nibble `b0 & 0x0f` (`0..15`) from Git packfile entry header byte 0 (`0..255`).

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
