# utf8/prev_boundary_off@0.0.0

Given a valid byte offset `off` (`1 <= off <= len`) in `[buf, buf + len)`, return the byte offset (`0..off - 1`) of the start of the preceding UTF-8 codepoint (the largest index `< off` whose byte is not a continuation byte `0x80..0xbf`, or `0` if all bytes in `[0, off)` are continuations).

- Returns `-1` if `off == 0` or `off > len`.
- Pure read-only, single bounded loop (`<= off` iterations), zero stack bytes.
