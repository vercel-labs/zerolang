# flac/metadata_block_is_last@0.0.0

Extract the RFC 9639 §8.2 last-metadata-block flag (`(hdr_byte >> 7) & 1`) from FLAC metadata block header byte 0.

- Returns `1` if bit 7 is set (last metadata block before audio frames), else `0`.
- Straight-line, zero stack bytes, zero memory accesses.
