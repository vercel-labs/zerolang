# yaml/double_quoted_end@0.0.0

Scan a YAML 1.2 §7.3.1 double-quoted scalar `"..."` starting at `buf[0]` in `[buf, buf + len)`. Backslash escapes (`\x`) consume the following byte; unescaped ASCII control bytes (`< 0x20` other than HTAB/LF/CR) are rejected. Returns the byte offset (`2..len`) immediately past the closing `"`, or `-1` if invalid or unclosed.
