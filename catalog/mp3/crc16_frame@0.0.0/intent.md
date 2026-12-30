# mp3/crc16_frame@0.0.0

Compute the ISO/IEC 11172-3 §2.4.3.1 MPEG-1/2 Layer III frame CRC-16 (polynomial `0x8005`, MSB-first, initial value `0xffff`, `len <= 4096`) over `buf[0..len)`.

- Returns the 16-bit unsigned CRC (`0..65535`) on success, or `-1` if `len > 4096`.
