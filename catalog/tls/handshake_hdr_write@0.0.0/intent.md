# tls/handshake_hdr_write@0.0.0

Validate and write a 4-byte RFC 8446 / 5246 TLS Handshake header `(ht, body_len)` (`ht` a valid standard `HandshakeType`, `body_len <= 16777215`) into `out[0..out_len)` (`out_len >= 4`), returning `4` on success or `-1` (leaving memory untouched) if invalid or short.

Pure memory-write leaf, 0 stack bytes.
