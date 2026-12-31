# json/validate@0.0.0

Validate whether `[buf, buf + len)` is a complete, well-formed RFC 8259 JSON document (optional leading whitespace, one complete JSON value with up to 64 levels of nested objects and arrays, and optional trailing whitespace only).

- Enforces strict RFC 8259 grammar: double-quoted string keys followed by `:`, no trailing commas, balanced `{}` / `[]`, valid string escapes including 4-hex-digit `\uXXXX`, no unescaped control characters `< 0x20`, strict JSON numbers (no leading zeros, leading `+`, trailing `.`, or bare exponents), and exact `true` / `false` / `null` literals.
- Returns `1` if valid, `0` if invalid or nesting depth exceeds 64.
- Pure, single bounded loop (`<= len` iterations), zero stack bytes.
