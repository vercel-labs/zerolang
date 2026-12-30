# xml/ns_split_qname@0.0.0

Validate an ASCII XML Namespaces 1.0 `QName` (`NCName` or `NCName ':' NCName`) spanning all of `[buf, buf + len)`.

- Returns `len` if `[buf, buf + len)` is a valid unprefixed `NCName`, the 0-based colon offset (`1..len-2`) if it is a valid `prefix:local` QName, or `-1` if empty, malformed, contains multiple colons, or has an empty/invalid prefix or local part.
- Pure, single bounded loop (`<= len` iterations), zero stack bytes.
