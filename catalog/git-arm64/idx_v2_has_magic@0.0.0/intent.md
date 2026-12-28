# git-arm64/idx_v2_has_magic@0.0.0

Detect Git packfile index v2 header magic.

Checks whether `buf[0..len)` is at least 8 bytes, begins with `ff 74 4f 63` (`\377tOc`), and has big-endian u32 version `2`.
