# semver-arm64/is_compatible@0.0.0

Tests symmetric SemVer 2.0.0 API-line compatibility between two 12-byte core triples (same nonzero major, or both major `0` with same nonzero minor, or exact `0.0.patch`), returning `1` or `0`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
