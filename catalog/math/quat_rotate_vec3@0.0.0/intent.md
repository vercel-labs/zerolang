# math/quat_rotate_vec3@0.0.0

Rotates a 3D vector `v` (`float32[3]`, 12 bytes) by a unit quaternion `q` (`[x, y, z, w]`, `float32[4]`, 16 bytes) using `t = 2 * cross(q.xyz, v)`, `dst = v + q.w * t + cross(q.xyz, t)`, with pinned IEEE-754 single-precision rounding order across x86-64, arm64, and wasm32.
