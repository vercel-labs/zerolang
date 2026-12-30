# math/quat_mul@0.0.0

Computes the Hamilton quaternion product `dst = a * b` for quaternions stored as `[x, y, z, w]` (`float32[4]`, 16 bytes) using pinned IEEE-754 single-precision separate multiply/add rounding order across x86-64, arm64, and wasm32.
