# ogg/opus_head_parse@0.0.0

Parse and validate an RFC 7845 §5.1 `OpusHead` identification header from `buf[0..len)` into 7 little-endian 32-bit fields in `out[0..28)`: `{ channels, pre_skip, input_rate, output_gain_s32, mapping_family, streams, coupled }`.

- Validates `len >= 19`, magic `"OpusHead"`, `version == 1`, `channels in 1..255`, and mapping-family rules (`family == 0` requires `channels <= 2`; `family in {1, 255}` requires `len >= 21 + channels`, `streams >= 1`, `coupled <= streams`, `streams + coupled <= 255`).
- Returns consumed header bytes (`19` for family 0, `21 + channels` for family 1/255), or `-1` on invalid/truncated input (failing closed without writing `out`).
