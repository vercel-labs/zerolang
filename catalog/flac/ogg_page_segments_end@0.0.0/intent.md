# flac/ogg_page_segments_end@0.0.0

Compute the byte offset where an RFC 3533 §6 Ogg page v0 segment table ends (`27 + buf[26]`, i.e., the start of page payload data) for `buf[0..len)`:

- Validates `len >= 27`, `buf[0..4) == "OggS"`, `buf[4] == 0`, and `27 + buf[26] <= len`.
- Returns `27 + buf[26]` (`27..282`), or `-1` if invalid or truncated.
- Straight-line, zero stack bytes, arbitrary 1-byte alignment.
