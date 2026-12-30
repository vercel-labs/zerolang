# email/angle_addr_end_off@0.0.0

Companion to `email/angle_addr_off`: locate the closing `'>'` (`0x3e`) byte offset of a non-empty RFC 5322 / SMTP `<addr-spec>` inside `[hdr, hdr + len)` (rejecting empty `<>`, unclosed `<`, or nested `<`), returning `end_off` (`2..len-1`), or `-1`.

Pure, bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
