# tex/bc6h_full_block_decode@0.0.0

Bit-exact Khronos Data Format Specification 1.3 (§20 / D3D11 BC6H) 128-bit HDR block decoder covering all **14 BC6H modes** (`0..9` 2-subset transformed, `10` 1-subset direct 10-bit, `11..13` 1-subset transformed 11/12/16-bit) for both unsigned (`UF16`, `is_signed = 0`) and signed (`SF16`, `is_signed = 1`) formats, outputting `4×4 × 3` exact IEEE-754 binary16 half-float (`u16`) texels (`96` bytes).

## Signature
`(block: ptr<u8>, tables: ptr<u8>, is_signed: u64, out_rgb16f: ptr<u8>) -> i64`
- `block` (`read`, `align: 1`, `16` bytes): 128-bit little-endian BC6H compressed block.
- `tables` (`read`, `align: 1`, `1440` bytes): `[0..95]` = 32 × 3-byte Khronos 2-subset partition table (`u16 mask`, `u8 anc2`); `[96..1439]` = 14 × 96-byte Khronos Table 20.1 mode descriptors (`ep_bits`, `is_transformed`, `is_2sub`, `part_bit`, `field_bits[12]`, `n_frags`, and up to 26 × 3-byte bit-slice descriptors).
- `is_signed`: `0` (`UF16`) or `1` (`SF16`).
- `out_rgb16f` (`write`, `align: 2`, `96` bytes): decoded `4×4` RGB16F (`3 × u16` per pixel) in row-major order.
- Returns decoded BC6H mode (`0..13`) on success, or `-1` on reserved mode or invalid parameters.
