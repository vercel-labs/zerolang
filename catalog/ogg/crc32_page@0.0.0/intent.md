# ogg/crc32_page@0.0.0

Compute the RFC 3533 Ogg page CRC-32 (non-reflected polynomial `0x04c11db7`, initial value `0`, final XOR `0`, `len <= 4096`) over `buf[0..len)`.

- Returns the unsigned 32-bit CRC (`0..4294967295`) on success, or `-1` if `len > 4096`.
