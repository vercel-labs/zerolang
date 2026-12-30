# img/ripple_normal_disp_q8@0.0.0

Evaluates a smooth two-octave normal-driven water ripple reflection displacement
and depth-fading Fresnel attenuation using C1-smooth parabolic sine waves (zero
sawtooth discontinuities).

Given horizontal coordinate `x` (`0..4095`), depth below waterline `dy`
(`0..2047`), animated `phase` (`u32`), and perspective shift `amp_shift`
(`0..4`, yielding `±12 px` down to `±1 px` smooth displacement):
- `n1_u = psine_u((x + 3*dy + phase) & 63)` in `0..256`
- `n2_u = psine_half_u((2*(x + phase) + 5*dy) & 63)` in `0..128`
- `sh = 4 + amp_shift`
- `dx16 = (((n1_u + n2_u) >> sh) - (192 >> sh)) & 0xffff`
- `atten_q8 = (dy >> 1 >= 224) ? 16 : (240 - (dy >> 1))` (`16..240`)
- Returns `dx16 | (atten_q8 << 16)`.

## Contract

- Inputs: `x` (`0..4095`), `dy` (`0..2047`), `phase` (`u32`), `amp_shift` (`0..4`)
- Return: `packed_disp` (`u32`)
- Pure, branchless leaf routine: zero memory accesses, zero stack usage.
