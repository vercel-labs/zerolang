# utf8/nth_char_off@0.0.0

Return the 0-based byte offset (`0..len - 1`) of the `n`-th Unicode scalar value (`0`-based) in `[buf, buf + len)`, validating all preceding RFC 3629 UTF-8 sequences.

- Returns `-1` if `[buf, buf + len)` contains fewer than `n + 1` codepoints or if any byte before the `n`-th codepoint's start (or the `n`-th codepoint itself? No — validates up to and including the `n`-th codepoint's start, or validates every preceding sequence and checks that the `n`-th codepoint itself is a valid complete UTF-8 sequence!).
- Specifically: validates each codepoint completely; records `start_off` when a codepoint begins (`st == 0`), and when that codepoint finishes (`st` returns to `0`), if `cp_idx == n` returns `start_off`! That guarantees the `n`-th codepoint itself is ALSO valid and complete!
- Pure read-only, single bounded loop (`<= len` iterations), zero stack bytes.
