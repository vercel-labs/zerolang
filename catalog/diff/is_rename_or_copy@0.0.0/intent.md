# diff/is_rename_or_copy@0.0.0

Classify a Git diff rename/copy metadata line `[line, line + len)`:

- `1`: `"rename from "` (12 bytes)
- `2`: `"rename to "` (10 bytes)
- `3`: `"copy from "` (10 bytes)
- `4`: `"copy to "` (8 bytes)
- `0`: any other line

Straight-line, zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
