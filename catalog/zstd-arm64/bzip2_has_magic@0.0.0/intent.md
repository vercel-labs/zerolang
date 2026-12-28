# zstd-arm64/bzip2_has_magic@0.0.0

Detect bzip2 stream header magic and block-size digit.

Checks whether `buf[0..len)` is at least 4 bytes, begins with ASCII `BZh` (`42 5a 68`), and has block-size digit `buf[3]` in `'1'..'9'` (`0x31..0x39`).
