# font/glyf_compound_decode@0.0.0

Parses an OpenType composite `glyf` record (`numberOfContours == -1`, `16..4096` bytes) into up to `16` unpacked 16-byte component records `{ glyph_id: u16, flags: u16, arg1: i16, arg2: i16, a: i16, b: i16, c: i16, d: i16 }` (`a..d` in `F2Dot14`, defaulting to identity `16384, 0, 0, 16384`), supporting `ARG_1_AND_2_ARE_WORDS`, `ARGS_ARE_XY_VALUES`, `WE_HAVE_A_SCALE`, `WE_HAVE_AN_X_AND_Y_SCALE`, `WE_HAVE_A_TWO_BY_TWO`, and `MORE_COMPONENTS`.

## Signature
`(glyf: ptr<u8>, glyf_len: u64, out_comps: ptr<u8>) -> i64`
- `glyf` (`read`, `align: 1`, `glyf_len` in `[16, 4096]`): raw composite `glyf` table entry bytes.
- `out_comps` (`write`, `align: 2`, `256` bytes): receives `comp_count` 16-byte little-endian component records.
- Returns `comp_count` (`1..16`) on success, `-1` on invalid/non-composite/truncated input, `-2` if the glyph contains more than 16 components.
