# ulid/cmp_str@0.0.0

Compares two 26-byte ASCII ULID strings `a[0..26)` and `b[0..26)` in case-insensitive lexicographic order (folding `'a'..'z'` to `'A'..'Z'`), returning `-1` (`a < b`), `0` (`a == b`), or `1` (`a > b`).

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
