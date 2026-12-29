# audio/distance_atten_rolloff_f32@0.0.0

3D spatial inverse-distance clamped rolloff attenuation (`ref / (ref + rolloff*(clamp(dist, ref, max) - ref))`) with one-pole air-absorption low-pass filter (`air_lp_a`), returning `count`.
