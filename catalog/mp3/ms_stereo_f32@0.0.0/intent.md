# mp3/ms_stereo_f32@0.0.0

Decode MP3 Layer III M/S (Mid/Side) joint-stereo spectral lines in-place across `count` (`<= 576`) `f32` samples.

- Reads Mid from `left[i]` and Side from `right[i]` and writes `left[i] = (m + s) * 0.70710677f` and `right[i] = (m - s) * 0.70710677f` (`0x3f3504f3`).
- Fails closed (`-1`) if `count > 576`; otherwise returns `count`.
