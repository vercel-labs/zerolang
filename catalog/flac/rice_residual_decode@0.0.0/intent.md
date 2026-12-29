# flac/rice_residual_decode@0.0.0

Decode `count` (`<= 1024`) Golomb-Rice coded signed 32-bit residuals from MSB-first bitstream `src[0..src_len)` starting at `bit_off` with Rice parameter `rice_param` (`0..15`), writing results to `dst[0..count)`.

- Reads unary quotient `q` (`0..31`, fail-closed on runaway zero runs `>= 32` or EOF), reads `rice_param` MSB-first remainder bits `r`, forms `u = (q << rice_param) | r`, and unfolds zigzag `(u >> 1) ^ -(u & 1)`.
- Fails closed (`-1`) on invalid `rice_param > 15`, `count > 1024`, truncated bitstream, or runaway unary quotient; otherwise returns the updated `bit_off`.
