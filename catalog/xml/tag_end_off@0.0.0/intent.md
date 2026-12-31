# xml/tag_end_off@0.0.0

Validate and scan a complete XML 1.0 §3.1 start tag (`<name ...>`), empty-element tag (`<name .../>`), or end tag (`</name>`) starting at `[buf, buf + len)`.

- Enforces valid ASCII XML `Name`s, whitespace separation between attributes, quoted attribute values (`"..."` or `'...'`, respecting `>` inside quotes and rejecting raw `<`), and no attributes in end tags.
- Returns the 0-based byte offset immediately after `'>'` (`3..len`) on success, or `-1` if invalid or unterminated.
- Pure, single bounded loop (`<= len` iterations), zero stack bytes.
