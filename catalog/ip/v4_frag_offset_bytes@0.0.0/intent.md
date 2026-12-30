# ip/v4_frag_offset_bytes@0.0.0

Decodes the RFC 791 IPv4 fragment byte offset `(flags_frag & 0x1fff) * 8` (`0..65528`) from the 16-bit Flags + Fragment Offset field (`0..65535`).

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
