# json/array_count@0.0.0

Count the top-level elements of an RFC 8259 JSON array starting at `[buf, buf + len)` (after optional leading whitespace), validating nested values up to 64 levels and stopping at the matching `']'`.

- Returns the element count (`0..len`) on success, or `-1` if the input does not start with a valid JSON array, has syntax errors, is truncated, or exceeds 64 nesting levels.
- Pure, single bounded loop (`<= len` iterations), zero stack bytes.
