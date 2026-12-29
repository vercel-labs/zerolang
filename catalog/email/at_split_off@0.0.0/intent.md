# email/at_split_off@0.0.0

## x86_64

Return the 0-based byte offset of the unique `'@'` (`0x40`) separating local-part and domain in `[addr, addr + len)` (enforcing RFC 5321 lengths `3 <= len <= 254`, `1 <= at_off <= 64`, non-empty domain, and no second `'@'`), or `-1` if malformed.

- ABI: `rdi = addr` (readable, span `rsi`), `rsi = len` -> `rax = at_off` (`-1` or `1..64`).
- Edge cases: `"a@b"` -> `1`; `"alice@example.com"` -> `5`; `"@b"` -> `-1`; `"a@"` -> `-1`; `"a@b@c"` -> `-1`; 65-byte local -> `-1`; 255-byte total -> `-1`.

## arm64

Return the 0-based byte offset of the unique `'@'` (`0x40`) separating local-part and domain in `[addr, addr + len)` (enforcing RFC 5321 lengths `3 <= len <= 254`, `1 <= at_off <= 64`, non-empty domain, and no second `'@'`), or `-1` if malformed.

- ABI: `x0 = addr` (readable, span `x1`), `x1 = len` -> `x0 = at_off` (`-1` or `1..64`).
- Edge cases: `"a@b"` -> `1`; `"alice@example.com"` -> `5`; `"@b"` -> `-1`; `"a@"` -> `-1`; `"a@b@c"` -> `-1`; 65-byte local -> `-1`; 255-byte total -> `-1`.
