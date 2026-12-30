# ssh/u32_be_read@0.0.0

Read a 4-byte big-endian RFC 4251 §5 SSH `uint32` from `[buf, buf + len)` (`len >= 4`), returning its unsigned value (`0..4294967295`), or `-1` if `len < 4`.
