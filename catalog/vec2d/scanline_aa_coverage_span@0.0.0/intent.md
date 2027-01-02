# vec2d/scanline_aa_coverage_span@0.0.0

Analytic signed-area trapezoidal anti-aliased scanline coverage rasterizer for 2D vector edges (`1..4096` directed segments) over a scanline `[scan_y, scan_y + 1.0)` of width `1..2048`, supporting both `nonzero` (`fill_rule = 0`) and `evenodd` (`fill_rule = 1`) winding rules.

## Signature
`(edges: ptr<u8>, edges_bytes: u64, params: ptr<u8>, out_cov: ptr<u8>, width: u64, scratch: ptr<u8>) -> i64`
- `edges` (`read`, `align: 4`, `edges_bytes` in `[16, 65536]`): packed 16-byte directed segments `(x0, y0, x1, y1)` (`4 × f32`).
- `params` (`read`, `align: 4`, `16` bytes): `{ num_edges: u32 (1..4096), fill_rule: u32 (0=nonzero, 1=evenodd), scan_y: f32 (finite), _pad: u32 }`.
- `out_cov` (`write`, `align: 1`, `width` bytes in `[1, 2048]`): output `u8` AA coverage `[0..255]` per pixel.
- `scratch` (`readwrite`, `align: 4`, `8200` bytes): `f32` signed-area delta accumulator (`width + 1` floats).
- Returns `0` on success, `-1` on invalid parameters.
