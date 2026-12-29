# git-arm64/index_has_magic@0.0.0

Detect Git staging index (DIRC) v2/v3/v4 header magic.

Checks whether `buf[0..len)` is at least 12 bytes, begins with ASCII `DIRC` (`44 49 52 43`), and has big-endian u32 version `2`, `3`, or `4`.
