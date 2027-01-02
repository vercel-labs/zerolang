# video/yuv420_planar_to_rgba8@0.0.0

Converts a planar YUV420p frame (`Y`, `U`, `V` planes contiguous in `yuv`) into tightly packed RGBA8 pixels (`A = 255`) using exact ITU-R BT.601 (`mode=0`, VP8 default) or BT.709 (`mode=1`, HD WebM) 8-bit studio-swing fixed-point matrices with `(sum + 128) >> 8` rounding and `[0..255]` clamping.

## Signature
`(yuv: ptr<u8>, yuv_bytes: u64, width: u64, height: u64, mode: u64, out_rgba: ptr<u8>) -> i64`
- `yuv` (`read`, `align: 1`, `yuv_bytes` in `[6, 6144]`): contiguous `Y` (`w*h`), `U` (`(w/2)*(h/2)`), `V` (`(w/2)*(h/2)`).
- `width`, `height`: even integers in `[2, 64]` with `(width * height * 3) / 2 <= yuv_bytes`.
- `mode`: `0` = BT.601, `1` = BT.709.
- `out_rgba` (`write`, `align: 4`, `16384` bytes): tightly packed `width * height * 4` RGBA8 bytes.
- Returns `width * height` (pixel count) on success, or `-1` on invalid parameters.
