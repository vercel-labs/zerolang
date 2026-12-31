# xml/text_end_off@0.0.0

Scan XML 1.0 §2.4 character data from the start of `[buf, buf + len)` up to the next `'<'` (or end of buffer), rejecting any illegal `]]>` sequence inside text content.

- Returns the 0-based byte offset (`0..len`) of the first `'<'` (or `len` if none), or `-1` if `]]>` appears before `'<'`.
- Pure, single bounded loop (`<= len` iterations), zero stack bytes.
