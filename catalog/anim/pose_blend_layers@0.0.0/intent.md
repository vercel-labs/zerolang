# anim/pose_blend_layers

Skeletal animation pose blending and layered composition over `count` 64-byte bone transforms (`pos, quat, scale`) with per-bone mask weights. Supports Override Blend (`mode=0`, shortest-path NLERP) and Additive Layer (`mode=1`, scaled delta translation/scale + quaternion composition). Pinned-FP Tier 0.
