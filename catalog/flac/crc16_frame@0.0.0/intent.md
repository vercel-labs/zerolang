# flac/crc16_frame@0.0.0

Compute the RFC 9639 §9.3 FLAC frame footer CRC-16 (polynomial `0x8005`, MSB-first, initial value `0x0000`, `len <= 4096`) over `buf[0..len)`.

- Returns the 16-bit unsigned CRC (`0..65535`) on success, or `-1` if `len > 4096`.
