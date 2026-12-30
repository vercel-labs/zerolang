# utf8/utf16_len@0.0.0

Validate RFC 3629 UTF-8 in `[buf, buf + len)` and return the exact number of UTF-16 code units (`0..len`) required to represent it (1 code unit per BMP scalar `<= U+FFFF`, 2 code units per astral scalar `U+10000..U+10FFFF`), or `-1` on invalid UTF-8.

- Note that every valid UTF-8 sequence satisfies `utf16_units <= utf8_bytes` (`1..3 -> 1`, `4 -> 2`), so the return value is always in `0..len` on success.
- Pure read-only, single bounded loop (`<= len` iterations), zero stack bytes.
