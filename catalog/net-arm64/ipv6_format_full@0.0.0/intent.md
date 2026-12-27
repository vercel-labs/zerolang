# net-arm64/ipv6_format_full@0.0.0

Format a 16-byte network-order IPv6 address from readable `src` into its canonical uncompressed 39-byte lowercase RFC 4291 form (`xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx`) in disjoint writable `dst`.

- Returns `39` bytes written.
- Bounded loop (16 bytes), zero stack bytes, zero callee-saved registers modified.
