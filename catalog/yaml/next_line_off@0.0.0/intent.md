# yaml/next_line_off@0.0.0

Advance past the first YAML 1.2 §5.4 line break (`\r\n`, `\n`, or `\r`) in `[buf, buf + len)`, returning the byte offset (`0..len`) of the next line, or `len` if no line break occurs.
