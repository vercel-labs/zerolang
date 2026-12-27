# semver-arm64/cmp_numeric_ident@0.0.0

Compares two canonical (leading-zero-free) SemVer 2.0.0 numeric prerelease identifiers numerically at arbitrary precision (shorter length < longer length, equal length lexicographically), returning `-1`, `0`, or `1`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
