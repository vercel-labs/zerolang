# uuid/write_nil@0.0.0

Writes the RFC 9562 Section 5.9 Nil UUID (`00000000-0000-0000-0000-000000000000`, 16 zero bytes) into `buf` and returns `0`.

- Straight-line, zero stack bytes, zero callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
