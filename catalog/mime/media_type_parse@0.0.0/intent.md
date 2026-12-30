# mime/media_type_parse@0.0.0

Single-pass RFC 2045 §5.1 / RFC 9110 §8.3.1 `Content-Type` media-type parser over `[buf, buf + len)`.

Parses `[OWS] type "/" subtype [OWS] [";" parameters]` where `type` and `subtype` are non-empty RFC 2045 tokens.
Writes six little-endian `u32` span fields (24 bytes total) to disjoint writable output buffer `out_spans` (`align: 4`):
- `+0`: `type_off`, `+4`: `type_len`
- `+8`: `subtype_off`, `+12`: `subtype_len`
- `+16`: `params_off`, `+20`: `params_len`

Returns `1` if valid, `0` otherwise.
Formally proved for return range (`0..1`), bounded loop termination (`<= len` iterations), and native write-frame safety (zero writes outside `[out_spans, out_spans + 24)`); output span values are verified by live test cases across `x86_64`, `arm64`, and `wasm32`.
