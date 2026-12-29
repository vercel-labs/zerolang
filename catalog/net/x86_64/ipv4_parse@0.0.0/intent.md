# net/ipv4_parse

Parse a strict dotted-quad IPv4 address (`A.B.C.D`, each octet `0..255` with no leading zeros and no trailing bytes) in `[buf, buf + len)`. Returns the big-endian 32-bit address `(A<<24)|(B<<16)|(C<<8)|D` in `rax`, or `-1` if invalid.
