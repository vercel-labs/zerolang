# ksuid/timestamp_raw@0.0.0

Reads the raw 32-bit big-endian KSUID epoch offset (`0..4294967295`, seconds since `2014-05-13T16:53:20Z` = `1400000000`) from bytes `0..3` of a 20-byte KSUID buffer.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
