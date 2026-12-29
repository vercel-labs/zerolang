# ogg/vorbis_imdct_overlap@0.0.0

Perform Vorbis windowed overlap-add synthesis over `half_n` (`<= 1024`) `f32` samples.

- For each `i in 0..half_n-1`, computes `out[i] = prev[i] * win[half_n - 1 - i] + cur_left[i] * win[i]` and updates `prev[i] = cur_right[i]`.
- Fails closed (`-1`) if `half_n > 1024`; otherwise returns `half_n`.
