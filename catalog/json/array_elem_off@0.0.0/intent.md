# json/array_elem_off@0.0.0

Locate the 0-based byte offset of element `index` in an RFC 8259 JSON array starting at `[buf, buf + len)` (after optional leading whitespace), skipping preceding elements (including nested objects/arrays up to 64 levels) and verifying the target element starts with a valid RFC 8259 value token.

- Returns the byte offset (`1..len-1`) of element `index` on success, or `-1` if `index` is out of bounds, the input is not a valid JSON array, a preceding element has a syntax error, or nesting depth exceeds 64.
- Pure, single bounded loop (`<= len` iterations), zero stack bytes.
