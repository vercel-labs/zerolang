# math/mat4_ortho@0.0.0

Writes a right-handed column-major `[0, 1]` depth orthographic projection matrix into `dst` (`float32[16]`, 64 bytes) from `(left, right, bottom, top, znear, zfar)` with pinned IEEE-754 single-precision rounding order across x86-64, arm64, and wasm32.
