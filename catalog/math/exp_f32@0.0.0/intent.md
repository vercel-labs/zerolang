# math/exp_f32@0.0.0

Computes the single-precision natural exponential `exp(x)` using Cody-Waite range reduction (`r = (x - k*ln2_hi) - k*ln2_lo`), a degree-6 Horner polynomial, and split power-of-two scaling (`2^k1 * 2^k2`). Inputs below `-87.33654` flush cleanly to `+0.0`; inputs above `88.72283` clamp to the largest finite float32 exponential.
