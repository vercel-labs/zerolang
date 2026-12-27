# json-arm64/unescape_char@0.0.0

Decode the single-character RFC 8259 §7 JSON string escape byte following a backslash (`"` -> `0x22`, `\` -> `0x5C`, `/` -> `0x2F`, `b` -> `0x08`, `f` -> `0x0C`, `n` -> `0x0A`, `r` -> `0x0D`, `t` -> `0x09`).

- Returns the decoded byte value (`8..92`), or `-1` for any other byte (including `'u'`).
- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
