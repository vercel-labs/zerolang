# xml/pi_end_off@0.0.0

Validate and scan an XML 1.0 §2.6 processing instruction (`<?Target ... ?>`) starting at `[buf, buf + len)`.

- Requires `<?` followed by a valid ASCII XML `Name`, then either `?>` or XML whitespace + body ending at `?>`.
- Returns the 0-based byte offset immediately after `?>` (`5..len`) on success, or `-1` if invalid or unterminated.
- Pure, single bounded loop (`<= len` iterations), zero stack bytes.
