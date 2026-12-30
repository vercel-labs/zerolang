# font/coverage_to_alpha_u8

Convert a scanline of accumulated signed Q16 edge coverage deltas `cov[0..width]` (`i32`,
where `65536` equals `1.0` full pixel coverage) into 8-bit anti-aliased alpha coverage
`out_alpha[0..width]` (`u8`) via prefix-sum integration and the non-zero winding rule:
`acc += cov[x]; a = min(255, (|acc| + 128) >> 8)`.
Returns `width`, or `-1` if `width > 1024`.
