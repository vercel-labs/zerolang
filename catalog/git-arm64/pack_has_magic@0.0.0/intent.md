# git-arm64/pack_has_magic@0.0.0

Detect Git packfile v2/v3 header magic.

Checks whether `buf[0..len)` is at least 12 bytes, begins with ASCII `PACK` (`50 41 43 4b`), and has big-endian u32 version `2` or `3`.
