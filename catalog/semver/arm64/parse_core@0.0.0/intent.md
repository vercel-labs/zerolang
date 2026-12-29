# semver-arm64/parse_core@0.0.0

Parses a strict SemVer 2.0.0 core string `MAJOR.MINOR.PATCH` (no leading zeros, unsigned 32-bit components) into a 12-byte little-endian `{ u32 major, u32 minor, u32 patch }` struct, returning `1` on success and `0` on invalid input.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
