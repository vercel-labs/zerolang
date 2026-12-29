# music/beat_peak_pick@0.0.0

Detect onset/beat peak indices from `n` (`<= 1024`) `u32` fixed-point onset-strength frames in `flux`, writing up to `out_cap` (`<= 1024`) peak frame indices (`u32` LE) to `out_peaks` using `cfg = { u32 half_win, u32 delta, u32 min_gap, u32 reserved }`.

- Frame `i` is selected as a peak when it is a positive local maximum over `[max(0, i - half_win), min(n - 1, i + half_win)]`, satisfies the exact division-free adaptive threshold `flux[i] * wlen > wsum + delta * wlen`, and satisfies `i >= next_allowed` (updating `next_allowed = i + min_gap`).
- Validates `n <= 1024`, `out_cap <= 1024`, `1 <= half_win <= 32`, and `min_gap >= 1`; fails closed (`-1`) without modifying `out_peaks` on invalid config, otherwise returns the number of peaks written.
