# tex/bc7_mode_4_7_decode@0.0.0

Bit-exact Khronos Data Format Specification 1.3 (§21 / D3D11 BC7) 128-bit block decoder for BC7 modes `4`, `5`, `6`, and `7` (including channel rotation `0..3`, index-selection swap, per-endpoint P-bits, 2-subset Mode 7 partitions via `part_lut`, and exact Khronos 2/3/4-bit interpolation weights).

## Signature
`(block: ptr<u8>, part_lut: ptr<u8>, out_rgba: ptr<u8>) -> i64`
- `block` (`read`, `align: 1`, `16` bytes): 128-bit little-endian BC7 compressed block.
- `part_lut` (`read`, `align: 1`, `192` bytes): 64 × 3-byte Khronos 2-subset partition table (`[0..1]` = little-endian 16-bit pixel subset mask, `[2]` = anchor2 index in `1..15`).
- `out_rgba` (`write`, `align: 4`, `64` bytes): decoded `4×4` RGBA8 pixels in row-major order.
- Returns decoded BC7 mode (`4`, `5`, `6`, or `7`) on success, or `-1` if the block mode is not in `{4, 5, 6, 7}` or `anchor2` is out of range.
