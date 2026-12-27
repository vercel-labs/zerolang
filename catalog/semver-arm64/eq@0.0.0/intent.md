# semver-arm64/eq@0.0.0

Tests whether two 12-byte little-endian SemVer 2.0.0 core triples `{ u32 major, u32 minor, u32 patch }` are equal, returning `1` or `0`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
