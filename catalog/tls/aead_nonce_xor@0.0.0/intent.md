# tls/aead_nonce_xor@0.0.0

RFC 8446 §5.3 per-record AEAD nonce construction: given `iv[0..len)`, `out[0..len)` (`len >= 12`, disjoint), and 64-bit record sequence number `seq`, writes the 12-byte nonce into `out[0..12)` by copying `iv[0..4)` and XORing `iv[4..12)` with `seq` encoded big-endian. Returns `12` on success, or `-1` (leaving `out` untouched) if `len < 12`.

Pure memory-write leaf, 0 stack bytes.
