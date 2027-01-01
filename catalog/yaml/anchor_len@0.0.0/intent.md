# yaml/anchor_len@0.0.0

Return the byte length (`0` or `2..len`) of a YAML 1.2 §6.9.2 `&anchor` or `*alias` token at the start of `[buf, buf + len)` (prefix `'&'` or `'*'` followed by one or more non-whitespace, non-linebreak, non-flow-indicator bytes), or `0` if invalid.
