# zstd_frame_hdr_parse@0.0.0

Validate an RFC 8878 §3.1.1.1 Zstandard frame header prefix at `[buf, buf + len)`: 4-byte magic `28 b5 2f fd`, Frame Header Descriptor byte (`FHD`, bit 3 reserved == 0), and (when `Single_Segment` bit 5 == 0) the following `Window_Descriptor` byte (`len >= 6`). Returns packed `(window_desc << 8) | fhd` (with `window_desc == 0` when `Single_Segment == 1`), or `-1` on invalid or truncated headers.
