# flac/mp3_frame_version@0.0.0

Decode the ISO/IEC 11172-3 MPEG audio version from frame header byte 1 (`b1`):

- If `(b1 & 0xe0) != 0xe0` (upper 3 sync bits not all 1), returns `0`.
- Otherwise decodes `(b1 >> 3) & 3`: `3` -> `1` (MPEG 1), `2` -> `2` (MPEG 2), `0` -> `3` (MPEG 2.5), `1` -> `0` (reserved).
- Straight-line, zero stack bytes, zero memory accesses.
