# uuid/write_max@0.0.0

Writes the RFC 9562 Section 5.10 Max UUID (`ffffffff-ffff-ffff-ffff-ffffffffffff`, 16 `0xff` bytes) into `buf` and returns `0`.

- Straight-line, zero stack bytes, zero callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
