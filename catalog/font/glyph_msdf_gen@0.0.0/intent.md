# font/glyph_msdf_gen@0.0.0

Generates a Multi-Channel Signed Distance Field (MSDF, Chlumský 2015) RGB8 glyph bitmap (`width × height × 3`, up to `64×64`) from `1..256` edge-colored directed segments `{ x0: f32, y0: f32, x1: f32, y1: f32, color_mask: u32 }` (`color_mask` bits `0=R, 1=G, 2=B`), computing exact closest-segment signed distance per channel with orthogonality corner tie-breaking and mapping `clamp(0.5 + d / (2 * px_range), 0, 1) * 255` (`median(R, G, B)` reconstructs sharp glyph corners).

## Signature
`(edges: ptr<u8>, params: ptr<u8>, out_rgb: ptr<u8>, out_bytes: u64) -> i64`
- `edges` (`read`, `align: 4`, `5120` bytes): up to `256` 20-byte colored edges `(x0, y0, x1, y1, color_mask)` (all coordinates finite `|v| <= 1e6`).
- `params` (`read`, `align: 4`, `24` bytes): `{ num_edges: u32 (1..256), width: u32 (1..64), height: u32 (1..64), px_range: f32 (0.25..32.0), origin_x: f32, origin_y: f32 }`.
- `out_rgb` (`write`, `align: 1`, `out_bytes` in `[3, 12288]`): receives `width * height * 3` RGB8 MSDF bytes.
- Returns `width * height * 3` on success, `-1` on invalid parameters or non-finite inputs, `-2` if `out_bytes < width * height * 3`.
