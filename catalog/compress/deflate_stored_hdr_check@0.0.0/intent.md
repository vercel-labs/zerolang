# compress/deflate_stored_hdr_check

Validate an RFC 1951 §3.2.4 byte-aligned stored DEFLATE block header at `[buf, buf + len)` (BTYPE=00, zero padding bits, `LEN ^ NLEN == 0xFFFF`, `5 + LEN <= len`). Returns `LEN` (`0..len-5`), or `-1` if invalid or truncated.
