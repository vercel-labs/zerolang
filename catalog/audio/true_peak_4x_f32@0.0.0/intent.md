# audio/true_peak_4x_f32@0.0.0

4x oversampled Catmull-Rom cubic true-peak meter (BS.1770 inter-sample peak detector): evaluates 4 polyphase sub-samples per input float32 sample and tracks the running maximum absolute peak in `state[3]`, returning `count`.
