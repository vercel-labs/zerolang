# caption/srt_time_format@0.0.0

Format a millisecond timestamp (`ms <= 359999999`, i.e., `99:59:59,999`) into exact 12-byte SubRip (SRT) ASCII `HH:MM:SS,mmm` in `dst[0..dst_len)`.

- Returns `12` on success, or `-1` if `ms > 359999999` or `dst_len < 12` (failing closed without writing `dst`).
