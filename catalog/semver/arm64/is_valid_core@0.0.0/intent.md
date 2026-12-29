# semver-arm64/is_valid_core@0.0.0

Validates a byte buffer as a strict SemVer 2.0.0 core version `MAJOR.MINOR.PATCH` (three dot-separated unsigned 32-bit decimal identifiers with no leading zeros), returning `1` when valid and `0` otherwise.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
