# md/setext_underline_level@0.0.0

Parse a CommonMark §4.3 setext heading underline in `[line, line + len)`: after `0..3` leading spaces, return `1` for one or more `'='` characters or `2` for one or more `'-'` characters followed only by optional SP/HTAB and optional CR/LF; else `0`.
