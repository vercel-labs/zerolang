# ip-arm64/v4_ihl_bytes@0.0.0

Decode RFC 791 IPv4 header byte length from version/IHL byte.

Returns `(buf[0] & 0x0f) * 4` (`20..60`) when `len >= 20`, IP version == 4, and IHL >= 5, else `0`.
