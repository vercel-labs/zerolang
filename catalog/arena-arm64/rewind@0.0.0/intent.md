# arena-arm64/rewind@0.0.0

Rewinds an `arena_v1` bump pointer back to `base + saved_offset` when `saved_offset <= cur - base` (returning `0`), or leaves the header untouched and returns `-22` (`-EINVAL`) otherwise.

- Straight-line, 0 stack bytes, 0 callee-saved registers modified.
