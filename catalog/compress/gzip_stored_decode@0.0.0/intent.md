# compress/gzip_stored_decode@0.0.0

## x86_64

Decodes and CRC-32-verifies a minimal RFC 1952 gzip stream containing a single final DEFLATE stored block from `src[0..src_len-1]` into disjoint writable buffer `dst`, returning the decoded payload length or `-1` on any header, LEN/NLEN, stream-length, IEEE 802.3 CRC-32, or ISIZE error.

- Nested bounded loop (`max_iterations = 8 * src_len`), 8 stack bytes for saved `rbx`.
- Requires `dst` (span `src_len`) and `src` (span `src_len`) to be disjoint.

## arm64

Decodes and CRC-32-verifies a minimal RFC 1952 gzip stream containing a single final DEFLATE stored block from `src[0..src_len-1]` into disjoint writable buffer `dst`, returning the decoded payload length or `-1` on any header, LEN/NLEN, stream-length, IEEE 802.3 CRC-32, or ISIZE error.

- Nested bounded loop (`max_iterations = 8 * src_len`), zero stack bytes, zero callee-saved registers modified.
- Requires `dst` (span `src_len`) and `src` (span `src_len`) to be disjoint.
