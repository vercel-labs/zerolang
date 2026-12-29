# flac/streaminfo_parse@0.0.0

Parse and validate an RFC 9639 FLAC `STREAMINFO` metadata block payload (`len >= 34`) from `buf[0..len)`.

- Extracts `min_block_size` (`>= 16`), `max_block_size` (`>= min_block_size`), 20-bit `sample_rate` (`> 0`), 3-bit `channels` (`1..8`), 5-bit `bits_per_sample` (`4..32`), and 36-bit `total_samples`.
- Writes 32-byte LE struct `{ u32 min_block, u32 max_block, u32 sample_rate, u32 channels, u32 bps, u32 reserved, u64 total_samples }` to `out` only on success and returns `0`, or `-1` on malformed/truncated input.
