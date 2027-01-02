# audio/sinc_kaiser_taps_f32@0.0.0

Generates an odd-length windowed-sinc Kaiser-Bessel low-pass FIR filter kernel (`f32` taps) using 30-term `f64` modified Bessel `I0(x)` and range-reduced `f64` `sin(2*pi*fc*d) / (pi*d)` with optional unity-DC gain normalization.

## Signature
`(params: ptr<u8>, out_taps: ptr<u8>, out_bytes: u64) -> i64`
- `params` (`read`, 16 bytes, `align: 4`):
  - `[0..3]` `num_taps` (`u32`): odd integer in `[3, 1023]`.
  - `[4..7]` `cutoff` (`f32`): normalized cutoff frequency `fc / fs` strictly in `(0.0, 0.5)`.
  - `[8..11]` `beta` (`f32`): Kaiser shape parameter in `[0.0, 14.0]`.
  - `[12..15]` `flags` (`u32`): `0` = normalize taps to unity DC gain (`sum == 1.0`), `1` = raw unnormalized `2*fc*sinc(2*fc*d)*w(d)`.
- `out_taps` (`readwrite`, `out_bytes` bytes, `align: 4`, `out_bytes >= num_taps * 4`, max `4096`): receives `num_taps` `f32` taps.
- Returns `0` on success, `-1` on invalid parameters or undersized output buffer.
