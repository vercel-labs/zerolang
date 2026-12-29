# compress-arm64/gzip_stored_encode@0.0.0

Encodes `src[0..src_len-1]` into a complete RFC 1952 gzip stream containing a 10-byte minimal gzip header, a 5-byte final DEFLATE stored block header, verbatim payload bytes, a 4-byte little-endian IEEE 802.3 CRC-32 trailer, and a 4-byte little-endian ISIZE trailer, returning `src_len + 23`.

- Nested bounded loop (`max_iterations = 8 * src_len`), zero stack bytes, zero callee-saved registers modified.
- Requires `dst` (span `src_len + 23`) and `src` (span `src_len`) to be disjoint.
