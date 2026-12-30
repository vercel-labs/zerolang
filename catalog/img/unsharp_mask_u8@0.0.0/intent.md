# img/unsharp_mask_u8

Apply unsharp mask sharpening to `n` (`0..4096`) unsigned 8-bit samples: for each index `i`, compute `d = src[i] - blur[i]`; if `|d| >= threshold`, write `clamp(src[i] + ((d * amount_q8 + 128) >> 8), 0, 255)` to `dst[i]`, else copy `src[i]`.

## Parameters
- `dst`: writable `n`-byte output buffer
- `src`: readable `n`-byte original channel buffer
- `blur`: readable `n`-byte blurred channel buffer
- `n`: element count (`0..4096`)
- `params`: readable 8-byte `i32[2]` (`amount_q8`, `threshold`)
