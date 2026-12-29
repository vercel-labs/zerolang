# audio/biquad_coeffs_eq_f32@0.0.0

Computes RBJ Audio EQ Cookbook normalized biquad coefficients `{b0, b1, b2, a1, a2}` for all 8 filter types (`0=LPF, 1=HPF, 2=BPF, 3=Notch, 4=Allpass, 5=Peaking, 6=LowShelf, 7=HighShelf`) from `{cos_w0, sin_w0, Q, sqrt_A, mode}`, returning `1` on success or `0` on invalid parameters.
