# md/footnote_ref_end@0.0.0

Scan a GFM footnote reference `[^label]` starting at `buf[0..1] == "[^"` across `[buf, buf + len)`: requires one or more bytes strictly greater than `0x20` and excluding `0x7F`, `'['`, and `']'`, terminated by `']'`. Return the byte offset of closing `']'` (`3..len - 1`), or `-1`.
