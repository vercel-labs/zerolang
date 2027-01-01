# color/icc_tag_table_parse@0.0.0

Parses and validates the ICC.1 v2/v4 profile tag table at offset `128` (`132..16384` bytes), verifying the `'acsp'` magic signature, declared `profileSize`, and overflow-safe bounds (`tag_offset >= data_start`, `tag_size >= 4`, `tag_offset + tag_size <= profileSize`) for every tag entry, writing `1..64` little-endian 12-byte `{ sig: u32, offset: u32, size: u32 }` descriptors.

## Signature
`(icc: ptr<u8>, icc_len: u64, out_tags: ptr<u8>) -> i64`
- `icc` (`read`, `align: 1`, `icc_len` in `[132, 16384]`): raw ICC profile bytes.
- `out_tags` (`write`, `align: 4`, `768` bytes): receives `tag_count` 12-byte little-endian tag records.
- Returns `tag_count` (`1..64`) on success, `-1` on invalid/truncated profile or out-of-bounds tag span, `-2` if `tag_count > 64`.
