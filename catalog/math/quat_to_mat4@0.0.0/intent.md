# math/quat_to_mat4@0.0.0

Converts a unit quaternion `q = [x, y, z, w]` (`float32[4]`, 16 bytes) into a column-major 4x4 rotation matrix `dst` (`float32[16]`, 64 bytes) with pinned IEEE-754 single-precision rounding order across x86-64, arm64, and wasm32.
