# json/skip_value@0.0.0

Skip optional leading RFC 8259 whitespace and one complete RFC 8259 JSON value (object, array, string, number, `true`, `false`, or `null`, up to 64 nesting levels) at the start of `[buf, buf + len)`.

- Returns the 0-based byte offset immediately after the JSON value (`1..len`) on success, or `-1` on syntax error, empty input, missing delimiter after a number/literal, or nesting depth > 64.
- Pure, single bounded loop (`<= len` iterations), zero stack bytes.
