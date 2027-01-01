# tex/bc7_mode_0_3_decode@0.0.0

Bit-exact Khronos Data Format Specification 1.3 (§21 / D3D11 BC7) 128-bit block decoder for BC7 opaque RGB modes `0`, `1`, `2`, and `3` (2-subset Modes 1 & 3, 3-subset Modes 0 & 2, per-endpoint & shared P-bits, 2/3-subset anchor indices via `part_lut`, and exact Khronos 2/3-bit interpolation weights).

## Signature
`(block: ptr<u8>, part_lut: ptr<u8>, out_rgba: ptr<u8>) -> i64`
- `block` (`read`, `align: 1`, `16` bytes): 128-bit little-endian BC7 compressed block.
- `part_lut` (`read`, `align: 1`, `512` bytes): `[0..191]` = 64 × 3-byte 2-subset table (`u16 mask`, `u8 anc2`); `[192..511]` = 64 × 5-byte 3-subset table (`u32 mask2b` with 2-bit subset ID per pixel, `u8 anc23 = anc2 | (anc3 << 4)`).
- `out_rgba` (`write`, `align: 4`, `64` bytes): decoded `4×4` RGBA8 pixels (`A = 255`) in row-major order.
- Returns decoded BC7 mode (`0`, `1`, `2`, or `3`) on success, or `-1` if the block mode is not in `{0, 1, 2, 3}` or anchor indices are out of range.
