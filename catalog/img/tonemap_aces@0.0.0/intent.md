# img/tonemap_aces@0.0.0

Applies the Narkowicz ACES Filmic tone-mapping curve `clamp((x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14), 0, 1)` to linear HDR RGB in `xmm0`.
