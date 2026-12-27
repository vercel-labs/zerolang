# email/angle_addr_off@0.0.0

Locate a non-empty RFC 5322 / SMTP `<addr-spec>` inside `[hdr, hdr + len)` (rejecting empty `<>`, unclosed `<`, or nested `<`) and return the 0-based byte offset immediately after `'<'`, or `-1`.

- ABI: `rdi = hdr` (readable, span `rsi`), `rsi = len` -> `rax = addr_off` (`-1` or `1..len-2`).
- Edge cases: `"<a@b>"` -> `1`; `"Alice <alice@example.com>"` -> `7`; `"<>"` -> `-1`; `"<unclosed"` -> `-1`; `"<a<b@c>"` -> `-1`; `"plain@host"` -> `-1`.
