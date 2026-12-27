# semver-arm64/core_prefix_len@0.0.0

Returns the byte length of the SemVer 2.0.0 core prefix preceding the first `'-'` (prerelease) or `'+'` (build metadata) delimiter, or `len` if neither is present.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
