# html/tag_end_off@0.0.0

Quote-aware HTML5 tag scanner over `[buf, buf + len)`:

- Requires `len >= 2` and `buf[0] == '<'` (else returns `-1`).
- Scans `buf[1..len)` tracking single-quoted (`'...'`) and double-quoted (`"..."`) attribute values so embedded `>` inside quoted attributes does not terminate the tag prematurely.
- Returns the byte offset (`1..len-1`) of the first unquoted closing `>`, or `-1` if no unquoted closing `>` exists.

Pure, bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
