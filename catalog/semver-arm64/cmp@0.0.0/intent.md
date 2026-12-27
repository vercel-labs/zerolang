# semver-arm64/cmp@0.0.0

Compares two 12-byte little-endian SemVer 2.0.0 core triples `{ u32 major, u32 minor, u32 patch }`, returning `-1`, `0`, or `1`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
