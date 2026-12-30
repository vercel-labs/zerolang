# ip/v4_df_flag@0.0.0

Extracts the RFC 791 Don't Fragment (DF) bit `(flags_frag >> 14) & 1` (`0 | 1`) from the 16-bit IPv4 Flags + Fragment Offset field (`0..65535`).

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
