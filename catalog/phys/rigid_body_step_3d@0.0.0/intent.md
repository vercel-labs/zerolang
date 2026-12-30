# phys/rigid_body_step_3d

Semi-implicit Euler 3D rigid body integration step. Updates linear velocity,
position, angular velocity, and renormalized unit orientation quaternion from
applied force, torque, diagonal inverse inertia, and timestep `dt` (passed as
IEEE-754 `f32` bits). Pinned-FP Tier 0 (exact bit-for-bit across x86-64,
AArch64, and wasm32).
