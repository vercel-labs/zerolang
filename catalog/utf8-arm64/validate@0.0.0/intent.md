# utf8-arm64/validate@0.0.0

Strictly validate `[buf, buf + len)` as RFC 3629 UTF-8 using a 9-state DFA (`0..7` plus sink state `8`). Returns `0` if valid, `-1` if invalid.
