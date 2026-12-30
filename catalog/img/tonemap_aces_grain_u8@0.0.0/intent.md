# img/tonemap_aces_grain_u8@0.0.0

Applies a smooth ACES-style filmic tone-mapping shoulder curve with up to 2.0x
HDR exposure headroom plus deterministic centered film grain to an 8-bit color
channel.

Given `val` (`0..255`), `exposure_q8` (`0..512`, `256 = 1.0x`), `grain_amp`
(`0..32`), and pixel/frame `seed` (`u32`):
- Scales `u = min(511, (val * exposure_q8) >> 8)`
- Evaluates the smooth zero-slope filmic shoulder `tm = (u * (1024 - u)) >> 10`
  (`0 -> 0`, `256 -> 192`, `511 -> 255`)
- Adds centered Knuth-hashed film grain scaled by `grain_amp / 16` and clamps to
  `0..255`.

## Contract

- Inputs: `val` (`0..255`), `exposure_q8` (`0..512`), `grain_amp` (`0..32`), `seed` (`u32`)
- Return: `out` (`0..255`)
- Pure, branchless leaf routine: zero memory accesses, zero stack usage.
