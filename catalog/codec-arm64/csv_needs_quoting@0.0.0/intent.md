# codec-arm64/csv_needs_quoting@0.0.0

Scans `buf[0..len)` per RFC 4180 and returns `1` if the field contains a comma (`,`), double-quote (`"`), CR (`\r`), or LF (`\n`), or `0` otherwise.

- 0 stack bytes, 0 callee-saved registers modified, table-free.
