# audio/pvoc_resynth_bin_f32@0.0.0

Phase vocoder polar-to-rectangular STFT bin resynthesizer: converts `(mag[k], phase[k])` into complex `(re, im)` float32 FFT bins via wrapped parabolic-polished sine/cosine (max error < 0.001, zero transcendentals), returning `bins`.
