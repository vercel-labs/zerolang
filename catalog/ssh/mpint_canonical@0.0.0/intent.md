# ssh/mpint_canonical@0.0.0

Validate RFC 4251 §5 canonical minimal two's-complement SSH `mpint` content bytes `[buf, buf + len)`: returns `1` if `len == 0` (zero), or `len == 1 && buf[0] != 0`, or `len >= 2` with neither redundant leading `0x00` (`buf[0] == 0 && (buf[1] & 0x80) == 0`) nor redundant leading `0xff` (`buf[0] == 0xff && (buf[1] & 0x80) != 0`), else `0`.
