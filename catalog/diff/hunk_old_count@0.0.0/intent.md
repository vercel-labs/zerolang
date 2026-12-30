# diff/hunk_old_count@0.0.0

Parse the old-file line count (`0..999999999`) from a unified diff hunk header `[line, line + len)` beginning with `"@@ -<start>[,<count>] "`:

- If `','` follows `<start>`, parses 1..9 decimal digits of `<count>` (`0..999999999`) terminated by `' '`.
- If `' '` follows `<start>` directly (omitted count per POSIX unified diff), returns `1`.
- Returns `-1` if malformed or >9 digits.
- Bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
