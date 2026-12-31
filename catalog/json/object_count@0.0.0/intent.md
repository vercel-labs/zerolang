# json/object_count@0.0.0

Count the top-level `"key": value` members of an RFC 8259 JSON object starting at `[buf, buf + len)` (after optional leading whitespace), validating nested values up to 64 levels and stopping at the matching `'}'`.

- Returns the member count (`0..len`) on success, or `-1` if the input does not start with a valid JSON object, has syntax errors, is truncated, or exceeds 64 nesting levels.
- Pure, single bounded loop (`<= len` iterations), zero stack bytes.
