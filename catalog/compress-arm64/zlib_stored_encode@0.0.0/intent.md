# compress-arm64/zlib_stored_encode@0.0.0

Encodes `src[0..src_len-1]` into a complete RFC 1950 zlib stream containing a 2-byte header (`78 01`), a 5-byte final DEFLATE stored block header, verbatim payload bytes, and a 4-byte big-endian Adler-32 trailer, returning `src_len + 11`.

- Bounded loop (`max_iterations = src_len`), zero stack bytes, zero callee-saved registers modified.
- Requires `dst` (span `src_len + 11`) and `src` (span `src_len`) to be disjoint.
