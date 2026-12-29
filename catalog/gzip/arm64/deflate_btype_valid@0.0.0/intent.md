# gzip-arm64/deflate_btype_valid@0.0.0

Validate RFC 1951 DEFLATE block header BTYPE bits.

Returns `1` iff RFC 1951 §3.2.3 DEFLATE block header byte `b0` has non-reserved `BTYPE = (b0 >> 1) & 3` in `0..2` (rejects reserved `3`), else `0`.
