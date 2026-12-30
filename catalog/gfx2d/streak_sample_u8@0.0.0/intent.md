# gfx2d/streak_sample_u8@0.0.0

Evaluates one motion-blur / streak accumulation sample along a particle trail
segment for a single 8-bit color channel and saturating-adds it into `dst_c`.

Given `dst_c`, `head_c`, `tail_c` in `0..255` and normalized trail position
`t_q8` in `0..256`, linearly interpolates `(head_c*(256 - t_q8) + tail_c*t_q8) >> 8`,
adds it to `dst_c`, and saturates at `255`.

## Contract

- Inputs: `dst_c, head_c, tail_c` (`u32`, `0..255`), `t_q8` (`u32`, `0..256`)
- Return: `out_c` (`u32`, `0..255`)
- Pure, branchless leaf routine: zero memory accesses, zero stack usage.
