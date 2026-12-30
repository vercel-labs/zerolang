# eth/mac_is_multicast@0.0.0

Return `1` if `[buf, buf + len)` (`len >= 6`) begins with an IEEE 802 multicast/group MAC address (`(buf[0] & 1) != 0`), else `0`.
