# font/fvar_axis_normalize

Normalize a variable font user-space axis coordinate `val` (16.16 signed fixed-point `i32`)
against an OpenType `fvar` axis triple `(min_val, def_val, max_val)` into an OpenType
`F2DOT14` normalized coordinate in `[-16384, +16384]` (`-1.0 .. +1.0`).
Returns `-32769` if `min_val > def_val` or `def_val > max_val`.
