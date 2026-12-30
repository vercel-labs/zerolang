# geom/uv_pack_skyline

Deterministic 2D UV chart rectangle atlas packer using next-fit shelf/row packing with exact integer bounds and overflow detection.

## Behavior

- `rects_in` (`n_rects * 8` bytes): `n_rects` `[w, h]` (`u32`) chart bounding boxes.
- `pos_out` (`n_rects * 8` bytes): `n_rects` `[x, y]` (`u32`) placed atlas origins.
- `atlas_w`, `atlas_h` (`u32`, `1..65536`): atlas dimensions.
- `n_rects` (`u32`, `0..256`).
- Places rectangles left-to-right along the current shelf `(cur_x, cur_y, shelf_h)`; wraps to `(0, cur_y + shelf_h)` when `cur_x + w > atlas_w`.
- Returns `0` if all rectangles fit, `1` if `atlas_w`/`atlas_h` out of `1..65536`, `n_rects > 256`, or any rectangle has `w == 0`, `h == 0`, `w > atlas_w`, or `h > atlas_h`, and `2` on vertical atlas overflow (`cur_y + h > atlas_h`).

## Determinism tier

Tier 1 (bit-exact): pure integer arithmetic agrees bit-for-bit across `x86_64`, `arm64`, and `wasm32`.
