# ogg/vorbis_floor1_curve@0.0.0

Render a Vorbis I §7.2.4 Floor 1 piecewise-linear amplitude curve across `n` (`1..1024`) frequency bins into `dst[0..n)` from `num_pts` (`2..64`) `{ u32 x, u32 y }` control points in `pts`.

- Pre-validates `pts[0].x == 0`, strictly increasing `pts[k].x > pts[k-1].x`, `pts[k].x <= n`, `pts[k].y <= 255`, and `pts[num_pts-1].x == n` before writing `dst`.
- Renders each segment with exact division-free Bresenham integer error accumulation (`y` in `0..255`).
- Fails closed (`-1`) without modifying `dst` on invalid parameters or non-monotonic/OOB points; otherwise returns `n`.
