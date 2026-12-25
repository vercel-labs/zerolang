# utf8-arm64/encode_one@0.0.0

Encodes a 32-bit Unicode scalar value `cp` into 1 to 4 UTF-8 bytes at `dst[0..3]` and returns the byte count written (`1..4`), or returns `-1` without modifying `dst` if `cp` is a UTF-16 surrogate (`0xD800..0xDFFF`) or exceeds `0x10FFFF`.
