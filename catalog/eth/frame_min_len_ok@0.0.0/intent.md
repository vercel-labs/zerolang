# eth/frame_min_len_ok@0.0.0

Validate standard IEEE 802.3 Ethernet frame length (`frame_len`, `0..65535`, excluding 4-byte FCS): returns `1` if `60 <= frame_len <= 1514` when `tagged == 0` or `60 <= frame_len <= 1518` when `tagged != 0`, else `0`.
