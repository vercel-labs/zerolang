# flac/metadata_block_len@0.0.0

Parse the 24-bit big-endian payload length (`(buf[1] << 16) | (buf[2] << 8) | buf[3]`) from an RFC 9639 §8.2 4-byte FLAC metadata block header at `buf[0..len)`:

- Returns `-1` if `len < 4` or if the block type `buf[0] & 0x7f == 127` (forbidden).
- Otherwise returns the payload length (`0..16777215`).
- Straight-line, zero stack bytes, arbitrary 1-byte alignment.
