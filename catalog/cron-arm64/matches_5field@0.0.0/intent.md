# cron-arm64/matches_5field@0.0.0

Tests whether a 40-byte 5-field cron schedule (`{ u64 min, u64 hour, u64 dom, u64 month, u64 dow }`) matches `(minute, hour, dom, month, dow)`, returning `1` when all 5 field bits are set and `0` otherwise.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
