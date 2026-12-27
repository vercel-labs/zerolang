# semver-arm64/caret_matches@0.0.0

Tests SemVer 2.0.0 caret compatibility (`^req` against `cand`) over 12-byte `{ u32 major, u32 minor, u32 patch }` structs, returning `1` if compatible and `0` otherwise.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
