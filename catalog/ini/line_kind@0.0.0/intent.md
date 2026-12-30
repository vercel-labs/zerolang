# ini/line_kind@0.0.0

Classify an INI / `.env` line in `[line, line + len)` after skipping leading SP/HTAB:

- `0` = blank (empty, `'\r'`, or `'\n'`)
- `1` = comment (`'#'` or `';'`)
- `2` = section header (`'['`)
- `3` = key-value line (non-empty key followed by `'='` or `':'` before NUL/CR/LF)
- `4` = other (malformed or non-assignment text)

Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
