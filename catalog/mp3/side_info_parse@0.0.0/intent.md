# mp3/side_info_parse@0.0.0

Parse and validate MPEG-1 Layer III side information (`17` bytes when `is_mono == 1`, `32` bytes when `is_mono == 0`) from `buf[0..len)`.

- Extracts `main_data_begin` (9 bits), `scfsi` (4 bits mono / 8 bits stereo), and granule 0 channel 0 `part2_3_length` (12 bits), `big_values` (9 bits, validated `<= 288`), `global_gain` (8 bits), and `window_switching_flag`/`block_type` (rejects reserved `block_type == 0` when `window_switching_flag == 1`).
- Writes 24-byte LE struct `{ u32 main_data_begin, u32 scfsi, u32 part2_3_length, u32 big_values, u32 global_gain, u32 side_info_bytes }` to `out` only on success and returns `17` or `32`, or `-1` on invalid/truncated input.
