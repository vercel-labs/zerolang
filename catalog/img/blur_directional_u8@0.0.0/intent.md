# img/blur_directional_u8

Apply a 5-tap symmetric directional blur along Q8 vector `(dx_q8, dy_q8)` over a `w × h` unsigned 8-bit image (`w * h <= npixels <= 4096`) with clamp-to-edge boundaries. Returns `0` on success or `-1` if `w <= 0`, `h <= 0`, or `w * h > npixels`.
