# clip_mask_combine@0.0.0

Combine `n` (`0..4096`) 8-bit clipping mask bytes from `src[0..n)` into disjoint `dst[0..n)` in place under clip op `op`: `0 = intersect` (`(d*s + 127) / 255`), `1 = union` (`d + s - (d*s + 127) / 255`), `2 = subtract` (`(d*(255 - s) + 127) / 255`), `3 = replace` (`s`). Uses exact rounded integer division by 255. Returns `0`.
