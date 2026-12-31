# xml/attr_val_end@0.0.0

Validate and scan a quoted XML 1.0 §2.3 attribute value (`"..."` or `'...'`) starting at `[buf, buf + len)`, rejecting raw `'<'` and malformed `&...;` entity/character references.

- Returns the 0-based byte offset immediately after the matching closing quote (`2..len`) on success, or `-1` if not quoted, contains raw `'<'` or invalid `&...;`, or is unterminated.
- Pure, single bounded loop (`<= len` iterations), zero stack bytes.
