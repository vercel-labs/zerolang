# time-arm64/civil_cmp@0.0.0

Compares two 12-byte little-endian civil dates `{ u32 year, u32 month, u32 day }` chronologically, returning `-1`, `0`, or `1`.

- Zero stack bytes, zero callee-saved registers modified, pure straight-line logic.
