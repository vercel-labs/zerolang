# semver-arm64/prerelease_valid@0.0.0

Validates a SemVer 2.0.0 §9 prerelease string (non-empty dot-separated `[0-9A-Za-z-]+` identifiers with no leading zeros on purely numeric identifiers), returning `1` when valid and `0` otherwise.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
