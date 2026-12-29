# caption/srt_time_parse@0.0.0

Parse a strict 12-byte SubRip (SRT) timestamp `HH:MM:SS,mmm` from `buf[0..len)`.

- Validates exact length `len == 12`, separators `:` at offsets 2 and 5, `,` at offset 8, decimal digits, `MM <= 59`, and `SS <= 59`.
- Returns total milliseconds (`0..359999999`) or `-1` on truncated, overlong, or malformed input.
