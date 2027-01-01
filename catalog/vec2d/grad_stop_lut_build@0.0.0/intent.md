# vec2d/grad_stop_lut_build@0.0.0

Builds a 256-entry packed RGBA8 (`1024`-byte) gradient lookup table from `1..64` sorted color stops `(f32 offset in [0, 1], u8 r, u8 g, u8 b, u8 a)`.

## Signature
`(stops: ptr<u8>, stops_bytes: u64, num_stops: u64, out_lut: ptr<u8>, out_bytes: u64) -> i64`
- `stops` (`read`, `align: 4`, `stops_bytes >= num_stops * 8`, max `512`): array of 8-byte stop records `{ offset: f32, r: u8, g: u8, b: u8, a: u8 }`, monotonically non-decreasing in `[0.0, 1.0]` (NaN rejected).
- `num_stops`: integer in `[1, 64]`.
- `out_lut` (`write`, `align: 4`, `out_bytes == 1024`): receives 256 RGBA8 entries (`t = i / 255.0` for `i = 0..255`).
- Returns `0` on success, `-1` on invalid arguments.
