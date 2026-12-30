# mp3/id3v2_hdr_parse@0.0.0

Parse and validate a 10-byte ID3v2 header (`ID3v2.2`, `ID3v2.3`, or `ID3v2.4`) from `buf[0..len)` into 5 little-endian `u32` fields in `out[0..20)`: `{ ver_major, ver_rev, flags, tag_size, total_size }`.

- Validates `len >= 10`, `"ID3"` magic, `ver_major in 2..4`, `ver_rev < 0xff`, reserved flag bits per ID3v2 version (`0x3f` for v2.2, `0x1f` for v2.3, `0x0f` for v2.4), and all four syncsafe size bytes `< 0x80`.
- Adds 10 bytes to `total_size` when an ID3v2.4 footer flag (`0x10`) is present.
- Returns `total_size` (`10 + tag_size + footer_bytes`) on success, or `-1` on malformed/truncated input (failing closed without modifying `out`).
