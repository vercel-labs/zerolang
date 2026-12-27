# uuid-arm64/variant@0.0.0

Classifies the RFC 9562 Section 4.1 variant bits in byte 8 of a 16-byte UUID buffer: `0` = NCS (`0xxx`), `1` = RFC 9562 (`10xx`), `2` = Microsoft (`110x`), `3` = reserved (`111x`).

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
- Accepts arbitrary 1-byte alignment in any readable memory region.
