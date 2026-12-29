# Convention (AArch64)

`x0 = dst` (align 2), `x1 = src` (align 2), `x2 = npixels` (`0..682`), `x3 = mat` (36 B, align 4), returns `x0 = 0`. Zero stack bytes.
