# audio/waveshape_overdrive_f32@0.0.0

In-place asymmetric rational overdrive waveshaper: evaluates `wet = u/(1+|u|) - dc` for `u = x*drive + bias` with DC bias removal `dc = bias/(1+|bias|)`, blends dry/wet by `mix`, and scales by `out_gain`, returning `count`.
