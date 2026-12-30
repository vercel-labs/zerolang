# tls/is_grease_u16@0.0.0

RFC 8701 GREASE (Generate Random Extensions And Sustain Extensibility) detector: returns `1` if `v` (`u16`, `0..65535`) is one of the 16 GREASE code points (`0x0a0a, 0x1a1a, ..., 0xfafa`, i.e., `(v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)`), else `0`.

Pure leaf, 0 stack bytes.
