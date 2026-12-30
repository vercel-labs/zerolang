# gzip/trailer_crc32@0.0.0

Extract the 32-bit little-endian CRC32 field (`buf[len - 8 .. len - 4)`) from the 8-byte RFC 1952 §2.3.1 GZIP member trailer when `len >= 18` (10-byte minimum header + 8-byte trailer), or `0` if `len < 18`.

- Straight-line, zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
