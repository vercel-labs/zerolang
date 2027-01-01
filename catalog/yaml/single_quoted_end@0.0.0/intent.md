# yaml/single_quoted_end@0.0.0

Scan a YAML 1.2 §7.3.2 single-quoted scalar `'...'` starting at `buf[0]` in `[buf, buf + len)`. Doubled apostrophes `''` stay inside the scalar. Returns the byte offset (`2..len`) immediately past the closing `'`, or `-1` if `[buf, buf + len)` does not start with `'` or is unclosed.
