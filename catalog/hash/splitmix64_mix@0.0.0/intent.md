# hash/splitmix64_mix@0.0.0

Applies the bijective SplitMix64 (Stafford Mix13) 64-bit finalizer (`z = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9; z = (z ^ (z >> 27)) * 0x94d049bb133111eb; return z ^ (z >> 31)`).

- Pure leaf, 0 stack bytes, 0 callee-saved registers modified.
