# frame_blend_u8@0.0.0

Linearly interpolate `nbytes` (`0..4096`) between two video frame buffers `frame_a[0..nbytes)` and `frame_b[0..nbytes)` into `dst[0..nbytes)` using Q8 fixed-point blend weight `weight_q8` in `0..256` (returns `-1` if `weight_q8 > 256`): `dst[i] = (frame_a[i] * (256 - weight_q8) + frame_b[i] * weight_q8 + 128) >> 8`. Works identically on RGB8, RGBA8, or planar YUV8 frames. Disjoint `dst` from `frame_a` and `frame_b`. Returns `0`.
