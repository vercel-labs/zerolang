# tex/etc2_eac_block_decode@0.0.0

Bit-exact Khronos Data Format Specification 1.3 (§24) decoder for ETC2 RGB8 (`mode = 0`, 64-bit block, alpha = 255) and ETC2 RGBA8 with EAC 8-bit alpha (`mode = 1`, 64-bit EAC alpha block followed by 64-bit ETC2 RGB8 block), covering all 5 ETC2 RGB modes (Individual `0`, Differential `1`, T-mode `2`, H-mode `3`, Planar `4`) and all 16 EAC modifier tables.

## Signature
`(block: ptr<u8>, mode: u64, out_rgba: ptr<u8>) -> i64`
- `block` (`read`, `align: 1`, `16` bytes): compressed ETC2 block (`block[0..7]` when `mode = 0`; `block[0..7]` EAC alpha + `block[8..15]` ETC2 RGB when `mode = 1`).
- `mode`: `0` (ETC2 RGB8) or `1` (ETC2 RGBA8 + EAC alpha).
- `out_rgba` (`write`, `align: 4`, `64` bytes): decoded 4×4 RGBA8 pixels in row-major order.
- Returns decoded ETC2 sub-mode (`0..4`) on success, or `-1` on invalid `mode`.
