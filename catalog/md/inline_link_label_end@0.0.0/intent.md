# md/inline_link_label_end@0.0.0

Scan a CommonMark §6.3 non-empty link label `[...]` starting at `buf[0] == '['` across `[buf, buf + len)`: backslash escapes the next byte, unescaped `'['` is rejected, and returns the byte offset of closing `']'` (`2..len - 1`), or `-1`.
