# xml/attr_count@0.0.0

Validate an XML 1.0 §3.1 start or empty-element tag (`<name attr1="v1" ...>` or `<name .../>`) starting at `[buf, buf + len)` and return the number of attributes (`0..len`), or `-1` if invalid, unterminated, or an end tag.

- Pure, single bounded loop (`<= len` iterations), zero stack bytes.
