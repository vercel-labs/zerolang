# img/blur_box_1d_u8

Apply one O(N) sliding-window 1D box blur pass of radius `r` (`0..16`, window `2r+1`) with clamp-to-edge boundaries to `n` (`0..4096`) unsigned 8-bit samples using caller-supplied `inv_win_q16 = round(65536 / (2r+1))`.
