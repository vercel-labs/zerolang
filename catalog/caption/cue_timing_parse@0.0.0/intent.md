# caption/cue_timing_parse@0.0.0

Parse a strict SRT or WebVTT cue timing line (`HH:MM:SS,mmm --> HH:MM:SS,mmm` or `HH:MM:SS.mmm --> HH:MM:SS.mmm`) from `buf[0..len)`.

- Requires `len >= 29`, exact `" --> "` arrow, matching `,` or `.` millisecond separators, valid `MM/SS <= 59`, and `end_ms >= start_ms`.
- If `len > 29`, requires ASCII whitespace (` `, `\t`, `\r`, `\n`) at `buf[29]`.
- Writes `{ u64 start_ms, u64 end_ms }` (16 bytes LE) to `out` only on success and returns `29`, or returns `-1` without modifying `out` on malformed input.
