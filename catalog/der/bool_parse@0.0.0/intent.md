# der/bool_parse@0.0.0

Parse a canonical X.690 §11.1 DER BOOLEAN TLV at `[buf, buf + len)` (`len >= 3`, `buf[0] == 0x01`, `buf[1] == 0x01`, `buf[2] == 0x00` -> `0`, `buf[2] == 0xff` -> `1`; non-canonical BER truthy octets `0x01..0xfe` are rejected with `-1`).

Pure leaf, 0 stack bytes.
