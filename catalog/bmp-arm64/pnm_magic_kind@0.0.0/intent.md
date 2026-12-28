# bmp-arm64/pnm_magic_kind@0.0.0

Classify Netpbm P1..P6 header magic.

Returns `1..6` when `len >= 3`, `buf[0..2]` is `P1`..`P6`, and `buf[2]` is ASCII whitespace (` `, `\n`, `\r`, `\t`) or comment `#`, else `0`.
