# yaml/tag_len@0.0.0

Return the byte length (`0..len`) of a YAML 1.2 §6.9.1 tag token at the start of `[buf, buf + len)`: verbatim `!<...>` (requiring non-empty body without whitespace/breaks/`<` and closing `>`), or shorthand/non-specific `!` followed by zero or more non-whitespace, non-linebreak, non-flow-indicator bytes. Returns `0` if `[buf, buf + len)` does not start with a valid tag.
