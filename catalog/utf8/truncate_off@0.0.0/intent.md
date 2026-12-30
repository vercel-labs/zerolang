# utf8/truncate_off@0.0.0

Find the largest UTF-8 codepoint boundary offset `<= min(len, max_bytes)` in `[buf, buf + len)` so slicing `[0, off)` never splits a multi-byte UTF-8 sequence.

- Returns `len` if `max_bytes >= len`, `0` if `max_bytes == 0`, `max_bytes` if `buf[max_bytes]` is not a continuation byte (`0x80..0xbf`), else the largest non-continuation offset `< max_bytes` (or `0`).
- Pure read-only, single bounded loop (`<= min(len, max_bytes)` iterations), zero stack bytes.
