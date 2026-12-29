# porter_duff_rgba8@0.0.0

Composite `n` (`0..1024`) premultiplied RGBA8 pixels `src[0..4*n)` onto disjoint premultiplied RGBA8 `dst[0..4*n)` in place under Porter-Duff mode `mode` (`0=clear`, `1=src`, `2=dst`, `3=src_over`, `4=dst_over`, `5=src_in`, `6=dst_in`, `7=src_out`, `8=dst_out`, `9=src_atop`, `10=dst_atop`, `11=xor`, `12=plus`). Uses exact rounded integer division by 255: `out_c = min(255, (src_c*fs + 127)/255 + (dst_c*fd + 127)/255)`. Returns `0`.
