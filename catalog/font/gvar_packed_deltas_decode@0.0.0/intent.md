# font/gvar_packed_deltas_decode@0.0.0

Decodes an OpenType `gvar` packed delta stream (`DELTAS_ARE_ZERO` `0x80`, `DELTAS_ARE_WORDS` `0x40`, and signed 8-bit runs of `1..64` values) into `target_count` (`1..2048`) signed `i16` deltas, returning the exact number of source bytes consumed so X- and Y-delta streams chain directly.

## Signature
`(src: ptr<u8>, src_len: u64, target_count: u64, out_deltas: ptr<u8>) -> i64`
- `src` (`read`, `align: 1`, `src_len` in `[1, 4096]`): packed `gvar` delta stream bytes.
- `target_count`: expected number of decoded `i16` deltas (`1..2048`).
- `out_deltas` (`write`, `align: 2`, `4096` bytes): receives `target_count` little-endian `i16` deltas.
- Returns consumed input byte count (`1..src_len`) on success, or `-1` on invalid parameters, truncated stream, or run overflow past `target_count`.
