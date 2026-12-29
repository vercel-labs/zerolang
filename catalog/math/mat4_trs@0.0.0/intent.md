# math/mat4_trs@0.0.0

Builds a column-major 4x4 affine transform `dst = T * R(q) * S` (`float32[16]`, 64 bytes) from a packed 48-byte TRS struct (`t[3]+pad`, `q[4]`, `s[3]+pad`) with pinned IEEE-754 single-precision rounding order across x86-64, arm64, and wasm32.
