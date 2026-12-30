# img/blur_motion_u8

Apply a 5-tap shutter-biased motion blur along velocity `(vx_q8, vy_q8)` with `shutter_bias_q8` (`0`=trailing, `128`=centered, `256`=leading) over a `w × h` unsigned 8-bit image (`w * h <= npixels <= 4096`) with clamp-to-edge boundaries.
