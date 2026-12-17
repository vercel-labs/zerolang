# math/sincos_f32@0.0.0

Computes `sin(rad)` in `xmm0` and `cos(rad)` in `xmm1` for `|rad| <= 2e5`, using pure SSE2 Cody-Waite quadrant reduction and degree-7/8 minimax polynomials, with zero x87 instructions. The three-term reduction is single precision, so past that bound the quadrant no longer follows the input.
