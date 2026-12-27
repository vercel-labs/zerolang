# net-arm64/ipv6_parse_hextet@0.0.0

Parse a single RFC 4291 §2.2 IPv6 16-bit group (`1*4HEXDIG`, case-insensitive) terminated by EOF or `':'` (`0x3A`) at the start of `[buf, buf + len)`.

- Returns packed `(digits_consumed << 16) | value` (`65536..327679`), or `-1` if empty, exceeding 4 hex digits, or terminated by a non-hex, non-colon byte.
- Pure, bounded loop (`<= 5` iterations), zero stack bytes, zero callee-saved registers modified.
