# jpeg_dequant_i16@0.0.0

Dequantize a 64-element signed 16-bit JPEG DCT block `coeff[0..128)` (`align: 2`) by a 64-element unsigned 8-bit quantization table `qtable[0..64)` into a 64-element signed 32-bit block `dst[0..256)` (`align: 4`): `dst[i] = (i32)coeff[i] * (i32)qtable[i]`. Disjoint buffers. Returns `0`.
