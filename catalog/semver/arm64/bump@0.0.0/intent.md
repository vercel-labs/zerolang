# semver-arm64/bump@0.0.0

Increments a 12-byte `{ u32 major, u32 minor, u32 patch }` SemVer 2.0.0 triple in-place (`level`: `0`=patch, `1`=minor, `2`=major), zeroing lower fields and returning `1` on `UINT32_MAX` overflow without mutating the buffer.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
