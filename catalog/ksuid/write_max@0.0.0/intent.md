# ksuid/write_max@0.0.0

Writes the 20-byte Max KSUID (all `0xff` bytes) into `buf` and returns `0`.

- Straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
