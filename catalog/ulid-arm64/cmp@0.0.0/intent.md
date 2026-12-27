# ulid-arm64/cmp@0.0.0

Compares two 16-byte ULIDs in unsigned big-endian lexicographic (chronological) order, returning `-1` (`a < b`), `0` (`a == b`), or `1` (`a > b`).

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
