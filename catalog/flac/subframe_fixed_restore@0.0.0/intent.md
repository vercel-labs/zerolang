# flac/subframe_fixed_restore@0.0.0

In-place RFC 9639 §9.2.5 FLAC fixed-predictor subframe restoration over `samples[0..count)` (`i32`, `count <= 1024`) for predictor order `order` (`0..4`, requiring `count >= order`).

- `order=0`: no-op
- `order=1`: `s[i] += s[i-1]`
- `order=2`: `s[i] += 2*s[i-1] - s[i-2]`
- `order=3`: `s[i] += 3*s[i-1] - 3*s[i-2] + s[i-3]`
- `order=4`: `s[i] += 4*s[i-1] - 6*s[i-2] + 4*s[i-3] - s[i-4]`
- Returns `count` on success, `-1` on invalid arguments (failing closed without modifying `samples`).
