# font/fvar_table_parse@0.0.0

Parses an OpenType `fvar` (Font Variations) table (`16..4096` bytes), validates header version/offsets/sizes and `min <= default <= max` bounds, and unpacks `1..16` variation axis records (converting Fixed 16.16 big-endian coordinates to IEEE-754 `f32`).

## Signature
`(fvar: ptr<u8>, fvar_len: u64, out_axes: ptr<u8>) -> i64`
- `fvar` (`read`, `align: 1`, `fvar_len` in `[16, 4096]`): raw OpenType `fvar` table bytes.
- `out_axes` (`write`, `align: 4`, `384` bytes): up to `16` unpacked 24-byte axis structs `{ tag: u32, min_val: f32, default_val: f32, max_val: f32, flags: u16, name_id: u16, _pad: u32 }`.
- Returns `axisCount` (`1..16`) on success, `-1` on malformed/truncated table or invalid axis bounds.
