# blend_hsl_rgba8@0.0.0

Apply W3C Compositing and Blending Level 1 non-separable HSL blend mode `mode` (`0=hue`, `1=saturation`, `2=color`, `3=luminosity`) to `n` (`0..1024`) RGBA8 pixels from `src[0..4*n)` into disjoint `dst[0..4*n)` in place. Uses exact integer `Lum(r,g,b) = (77*r + 150*g + 29*b + 128) >> 8`, `Sat(r,g,b) = max - min`, uniform `SetSat` (`((c - cmin)*s) / span`), and W3C `SetLum` + `ClipColor` with truncated-toward-zero integer division, combining alpha via `sa + (da*(255 - sa) + 127)/255`. Returns `0`.
