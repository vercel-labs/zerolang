# tap-arm64/is_version_line@0.0.0

Return `1` if `len >= 14` and `[buf, buf + 14)` matches `"TAP version 13"` or `"TAP version 14"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `<14`B -> `0`; `"TAP version 13\n"`, `"TAP version 14\n"` -> `1`; `"TAP version 12"` -> `0`.
