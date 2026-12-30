# tls/handshake_hdr_len@0.0.0

Validate a 4-byte RFC 8446 / 5246 TLS Handshake header `[buf, buf + len)` (`len >= 4`, `buf[0]` a valid standard `HandshakeType` in `{1, 2, 4, 8, 11..16, 20, 24}`) and return its 24-bit big-endian body length (`0..16777215`), or `-1` if short or malformed.

Pure leaf, 0 stack bytes.
