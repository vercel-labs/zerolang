# img/gif_frame_composite_rgba@0.0.0

GIF89a animated frame compositor onto an RGBA8 canvas: supports progressive and 4-pass GIF89a interlaced frames (`starts=[0,4,2,1], steps=[8,8,4,2]`), sub-rectangle `(fx, fy, fw, fh)` placement, RGB24 palette lookup (`pal_entries` 1..256), transparent color index skipping, and GIF89a disposal methods (`0/1` keep, `2` clear sub-rect to `bg_rgba`, `3` restore-previous compatible) across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(canvas_rgba, canvas_len, frame_idx, frame_len, palette_rgb[768], cfg[48]) -> pixels_drawn | -1`
- `cfg[48]` (`12 × u32` LE): `[0] cw`, `[4] ch`, `[8] fx`, `[12] fy`, `[16] fw`, `[20] fh`, `[24] trans_idx`, `[28] interlaced (0|1)`, `[32] disposal (0..3)`, `[36] bg_rgba`, `[40] pal_entries (1..256)`, `[44] reserved (0)`.
- Fails closed (`-1`) on invalid dims (`> 2048` or `0`), sub-rect OOB (`fx+fw > cw` or `fy+fh > ch`), `cw*ch*4 != canvas_len`, `fw*fh != frame_len`, `pal_entries` outside `1..256`, `interlaced > 1`, `disposal > 3`, or any pixel index `>= pal_entries`.
