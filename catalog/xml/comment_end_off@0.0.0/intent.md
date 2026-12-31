# xml/comment_end_off@0.0.0

Validate and scan an XML 1.0 §2.5 comment (`<!-- ... -->`) starting at `[buf, buf + len)`, rejecting any illegal `--` inside the comment body (including `--->`).

- Returns the 0-based byte offset immediately after `-->` (`7..len`) on success, or `-1` if `[buf, buf + len)` does not start with `<!--`, contains an illegal `--`, or is unterminated.
- Pure, single bounded loop (`<= len` iterations), zero stack bytes.
