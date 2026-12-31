# json/compact@0.0.0

Minify RFC 8259 JSON bytes in `[src, src + len)` into a disjoint caller-owned writable buffer `dst` of at least `len` bytes by stripping all insignificant JSON whitespace (`0x20`, `0x09`, `0x0A`, `0x0D`) outside string literals while preserving string contents verbatim.

- Rejects raw control bytes (`< 0x20`) inside strings, unknown escape sequences, and unterminated strings, returning `-1`.
- Returns exact compacted byte count (`0..len`) on success.
- Bounded loop (`<= len` iterations), zero stack bytes, writes only within `[dst, dst + len)`.
