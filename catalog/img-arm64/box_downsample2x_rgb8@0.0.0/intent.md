# box_downsample2x_rgb8@0.0.0

Downsample two adjacent packed RGB8 input rows `row0` and `row1` (each `6 * out_pixels` bytes = `2 * out_pixels` pixels) into one output row `dst` (`3 * out_pixels` bytes) using exact rounded 2×2 box averaging `(a + b + c + d + 2) >> 2` per channel. Contract precondition: `out_pixels` in `0..682` (statically verified; no runtime `> 682` branch). Returns `0`.
