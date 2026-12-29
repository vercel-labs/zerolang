# riff/chunk_find@0.0.0

Scan a RIFF (`is_be == 0`, `"RIFF"` magic, LE chunk sizes) or AIFF/IFF (`is_be == 1`, `"FORM"` magic, BE chunk sizes) container in `buf[0..len)` for the first chunk matching `target_fourcc` (packed LE 32-bit ASCII).

- Enforces `len >= 12`, valid container magic, strict word-aligned chunk bounds (`off + 8 + size <= len`), and bounded chunk count (`<= 512`).
- Fails closed (`-1`) on truncated headers, truncated chunk payloads, invalid `is_be`, or missing chunk; otherwise returns the chunk header byte offset (`>= 12`).
