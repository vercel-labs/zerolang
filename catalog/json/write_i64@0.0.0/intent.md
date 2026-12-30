# json/write_i64@0.0.0

Serialize a signed 64-bit integer `val` as an RFC 8259 decimal JSON number into `[dst, dst + cap)`.

- Handles `0`, positive integers, negative integers, and `INT64_MIN` (`-9223372036854775808`, 20 bytes).
- Returns exact bytes written (`1..20`) on success, or `-1` if `cap` is insufficient.
- Bounded loops (`<= 20` iterations each), zero stack bytes, writes only within `[dst, dst + cap)`.
