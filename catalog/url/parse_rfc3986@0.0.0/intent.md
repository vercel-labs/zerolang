# url/parse_rfc3986@0.0.0

Single-pass RFC 3986 §3 structural URI parser over `[uri, uri + len)`.

Writes ten little-endian `u32` span fields (40 bytes total) to disjoint writable output buffer `out_spans` (`align: 4`):
- `+0`: `scheme_off`, `+4`: `scheme_len`
- `+8`: `auth_off`, `+12`: `auth_len`
- `+16`: `path_off`, `+20`: `path_len`
- `+24`: `query_off`, `+28`: `query_len`
- `+32`: `frag_off`, `+36`: `frag_len`

Returns a 4-bit presence bitmask (`0..15`): `bit0 = has_scheme`, `bit1 = has_authority`, `bit2 = has_query`, `bit3 = has_fragment`.
Formally proved for `mask` range (`0..15`), bounded loop termination (`<= len` iterations), and memory-frame safety on `x86_64`/`arm64` (zero writes outside `[out_spans, out_spans + 40)`); output span values are verified by live test cases across `x86_64`, `arm64`, and `wasm32`.
