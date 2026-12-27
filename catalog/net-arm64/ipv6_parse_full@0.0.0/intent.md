# net-arm64/ipv6_parse_full@0.0.0

Parse a strict 39-byte uncompressed RFC 4291 §2.2 textual IPv6 address (`xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx`, case-insensitive ASCII hex) from `[src, src + len)` into a disjoint 16-byte network-order output buffer `dst`.

- Returns `16` on valid 39-byte uncompressed IPv6 input, or `-1` if `len != 39`, any colon separator is missing or misplaced, or any nibble is non-hex.
- Bounded loop (32 nibbles), zero stack bytes, zero callee-saved registers modified.
