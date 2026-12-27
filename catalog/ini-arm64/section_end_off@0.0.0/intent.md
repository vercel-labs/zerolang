# ini-arm64/section_end_off@0.0.0

Parse an INI `[section]` header starting at `line[0] == '['` within `[line, line + len)` (requiring non-empty name and rejecting nested `'['`, NUL, CR, or LF) and return the 0-based byte offset of `']'`, or `-1`.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = close_off` (`-1` or `2..len-1`).
- Edge cases: `"[core]"` -> `5`; `"[remote \"origin\"] ; cmt"` -> `16`; `"[]"` -> `-1`; `"[unclosed"` -> `-1`; `"[[a]]"` -> `-1`; `"[a\nb]"` -> `-1`.
