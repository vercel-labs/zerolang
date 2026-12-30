# diff/is_index_header@0.0.0

Validate a Git extended diff index line `[line, line + len)` beginning with `"index <hex1>..<hex2>"` where `<hex1>` and `<hex2>` each contain at least 4 ASCII hexadecimal digits (`[0-9a-fA-F]`):

- Returns `1` if valid, else `0`.
- Bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
