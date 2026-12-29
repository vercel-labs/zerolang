# time-arm64/civil_eq@0.0.0

Tests whether two 12-byte little-endian civil dates `{ u32 year, u32 month, u32 day }` are equal, returning `1` or `0`.

- Zero stack bytes, zero callee-saved registers modified, pure straight-line logic.
