# video/vp8_bool_encode_seq@0.0.0

Exact RFC 6386 §7.3 VP8 boolean arithmetic sequence encoder with full multi-byte carry propagation and standard 32-bit `prob=128` termination flush. Produces byte-for-byte identical streams to `libvpx`/`vp8_encode_bool` + `vp8_stop_encode` and round-trips losslessly through RFC 6386 `vp8_bool_decode` over complete sequences.

## Signature
`(syms: ptr<u8>, n_syms: u64, out_buf: ptr<u8>, out_cap: u64) -> i64`
- `syms` (`read`, `align: 1`, `512` bytes): `n_syms` pairs `(u8 bit ∈ {0,1}, u8 prob ∈ [1..255])`.
- `n_syms`: `0..256`.
- `out_buf` (`readwrite`, `align: 1`, `512` bytes): destination bitstream buffer (read-write for RFC 6386 carry propagation).
- `out_cap`: `8..512` bytes.
- Returns total emitted bytes (`<= out_cap`) on success, or `-1` on invalid symbol (`bit > 1` or `prob == 0`), invalid parameters, or `out_cap` overflow.
