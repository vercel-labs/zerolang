# font/cff_charstring_eval@0.0.0

Evaluates an OpenType CFF Type-2 Charstring (Adobe TN #5177, `1..2048` bytes) with a full 48-entry operand stack, supporting all Type-2 numeric encodings (`32..246`, `247..250`, `251..254`, `28` i16, `255` 16.16 fixed) and core outline operators (`rmoveto`, `hmoveto`, `vmoveto`, `rlineto`, `hlineto`, `vlineto`, `rrcurveto`, `endchar` with automatic subpath closure and optional leading width operand), flattening cubic Bézier curves into `steps_per_cubic` (`1..8`) uniform chords and emitting closed directed line segments `(x0, y0, x1, y1)`.

## Signature
`(cs: ptr<u8>, cs_len: u64, steps_per_cubic: u64, work: ptr<u8>, out_edges: ptr<u8>, out_bytes: u64) -> i64`
- `cs` (`read`, `align: 1`, `cs_len` in `[1, 2048]`): raw Type-2 charstring bytes.
- `steps_per_cubic`: uniform chord subdivisions per cubic Bézier (`1..8`).
- `work` (`read_write`, `align: 4`, `256` bytes): scratch memory for the 48-entry `f32` Type-2 operand stack.
- `out_edges` (`write`, `align: 4`, `out_bytes` in `[16, 32768]`): receives `edge_count` 16-byte directed segments `(x0, y0, x1, y1)`.
- Returns `edge_count` (`0..2048`) on success, `-1` on invalid parameters or malformed/unsupported charstring, `-2` on output buffer capacity overflow.
