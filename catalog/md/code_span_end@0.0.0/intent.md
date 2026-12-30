# md/code_span_end@0.0.0

Scan a CommonMark §6.1 inline code span starting at `buf[0] == '`'` across `[buf, buf + len)`: count the opening backtick run `k >= 1`, locate the first maximal closing run of exactly `k` backticks, and return the byte offset immediately after it (`2..len`), or `-1`.
