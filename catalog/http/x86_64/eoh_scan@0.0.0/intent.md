# http/eoh_scan

Scan HTTP/1.x headers in `[buf, buf + len)` for the first `\r\n\r\n` (`0D 0A 0D 0A`) end-of-headers delimiter. Returns the 0-based byte offset immediately after `\r\n\r\n` (`4..len`), or `-1` if absent.
