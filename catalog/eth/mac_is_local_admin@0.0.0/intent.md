# eth/mac_is_local_admin@0.0.0

Return `1` if `[buf, buf + len)` (`len >= 6`) begins with a locally administered IEEE 802 MAC address (`(buf[0] & 2) != 0`), else `0`.
