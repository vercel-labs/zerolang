# caption/vtt_time_parse@0.0.0

Parse a strict WebVTT timestamp `MM:SS.mmm` (9 bytes) or `HH:MM:SS.mmm` (12 bytes) from `buf[0..len)`.

- Validates exact length (`9` or `12`), `:` and `.` separators, decimal digits, `MM <= 59`, and `SS <= 59`.
- Returns total milliseconds (`0..359999999`) or `-1` on truncated, overlong, or malformed input.
