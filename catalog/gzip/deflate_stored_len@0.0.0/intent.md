# gzip/deflate_stored_len@0.0.0

Validate an RFC 1951 §3.2.4 uncompressed (`BTYPE = 00`) DEFLATE stored block header starting at `buf[0..len)`:

- Requires `len >= 5`, `(buf[0] & 6) == 0` (`BTYPE == 00`), 16-bit LE `LEN` and `NLEN` satisfying `(LEN ^ NLEN) == 0xffff`, and `5 + LEN <= len`.
- Returns `LEN` (`0..65535`) on success, or `-1` if invalid or truncated.
- Straight-line, zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
