# bit_read_lsb@0.0.0

Read `nbits` (`0..24`) LSB-first bits starting at `bit_pos` from byte span `[src, src + src_len)` (RFC 1951 §3.1.1 bitstream order). Returns the unsigned bit value, or `-1` if `nbits > 24` or `bit_pos + nbits > src_len * 8`.
