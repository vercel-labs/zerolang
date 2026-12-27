# semver-arm64/next_ident_len@0.0.0

Returns the byte length of the first dot-separated SemVer 2.0.0 prerelease or build-metadata identifier in `buf` (index of the first `'.'`, or `len` if none appears).

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
