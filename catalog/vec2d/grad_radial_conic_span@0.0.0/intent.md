# vec2d/grad_radial_conic_span@0.0.0

Renders a horizontal RGBA8 scanline span (`1..2048` pixels) of a radial (`mode = 0`) or conic/sweep (`mode = 1`) gradient by sampling a 256-entry RGBA8 lookup table (`1024` bytes) with `pad` (`0`), `repeat` (`1`), or `reflect` (`2`) spread modes.

## Signature
`(lut: ptr<u8>, params: ptr<u8>, out_rgba: ptr<u8>, out_bytes: u64) -> i64`
- `lut` (`read`, `align: 4`, `1024` bytes): 256-entry RGBA8 LUT (compatible with `vec2d/grad_stop_lut_build`).
- `params` (`read`, `align: 4`, `32` bytes): `{ mode: u32 (0=radial, 1=conic), spread: u32 (0=pad, 1=repeat, 2=reflect), cx: f32, cy: f32, param0: f32 (radius > 0 for radial, start_angle_rad for conic), start_x: f32, scan_y: f32, count: u32 (1..2048) }`.
- `out_rgba` (`write`, `align: 4`, `out_bytes` in `[4, 8192]`): receives `count` packed RGBA8 pixels (`count * 4 <= out_bytes`).
- Returns `0` on success, `-1` on invalid parameters.
