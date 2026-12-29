# audio/delay_line_fb_f32@0.0.0

Circular-buffer feedback delay/echo effect: reads delayed float32 sample `delay_samples` behind `write_idx`, writes clamped feedback `clamp(x + delayed*feedback, -4, 4)` into `ring`, mixes `x*dry + delayed*wet` in place, and returns `count`.
