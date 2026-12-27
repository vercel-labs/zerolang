# ksuid-arm64/set_timestamp_unix@0.0.0

Writes `unix_sec - 1400000000` into bytes `0..3` (big-endian) of a 20-byte writable KSUID (preserving payload bytes `4..19`), returning `0` on success or `1` if `unix_sec` is outside `[1400000000, 5694967295]` without mutating `buf`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
