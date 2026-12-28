# flac-arm64/mp3_has_sync@0.0.0

Detect ISO/IEC 11172-3 MPEG audio frame sync word.

Checks whether `buf[0..len)` is at least 4 bytes, starts with an 11-bit sync (`buf[0] == 0xff`, `(buf[1] & 0xe0) == 0xe0`), has non-reserved MPEG version (`(buf[1] & 0x18) != 0x08`), and non-reserved layer (`(buf[1] & 0x06) != 0`).
