# audio/ambisonics_foa_encode_f32@0.0.0

First-Order Ambisonics (FOA) ACN/SN3D B-format encoder: encodes `count` mono float32 samples into 4-channel interleaved `[W, Y, Z, X]` frames using direction vector `(dx, dy, dz)` and `gain`, returning `count`.
