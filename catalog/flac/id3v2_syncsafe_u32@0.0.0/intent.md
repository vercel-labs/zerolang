# flac/id3v2_syncsafe_u32@0.0.0

Decode a 4-byte ID3v2 §6.2 28-bit synchsafe integer from `buf[0..len)`:

- Returns `-1` if `len < 4` or any byte in `buf[0..4)` has bit 7 set (`>= 0x80`).
- Otherwise returns `(buf[0] << 21) | (buf[1] << 14) | (buf[2] << 7) | buf[3]` (`0..268435455`).
- Straight-line, zero stack bytes, arbitrary 1-byte alignment.
