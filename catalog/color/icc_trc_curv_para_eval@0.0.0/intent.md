# color/icc_trc_curv_para_eval@0.0.0

Evaluates an ICC.1 `curveType` (`'curv'`: identity, `u8Fixed8Number` gamma, or `2..4096`-entry `u16` piecewise-linear LUT) or `parametricCurveType` (`'para'`: function types `0..4`, including IEC 61966-2.1 sRGB) tone reproduction curve over `1..1024` `f32` samples clamped to `[0.0, 1.0]`.

## Signature
`(tag: ptr<u8>, tag_len: u64, samples: ptr<u8>, count: u64, out: ptr<u8>) -> i64`
- `tag` (`read`, `align: 1`, `tag_len` in `[12, 8204]`): raw ICC `'curv'` or `'para'` tag payload.
- `samples` (`read`, `align: 4`, `4096` bytes): `count` (`1..1024`) finite `f32` input values (`|x| <= 1e6`, clamped to `[0, 1]` before evaluation).
- `out` (`write`, `align: 4`, `4096` bytes): receives `count` evaluated `f32` outputs clamped to `[0.0, 1.0]`.
- Returns `count` on success, or `-1` on invalid/truncated tag, unsupported `para` function type, out-of-range gamma (`[0.05..16.0]`), or non-finite inputs.
