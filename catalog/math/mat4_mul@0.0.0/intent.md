# math/mat4_mul@0.0.0

## x86_64

Multiplies two 16-byte-aligned column-major 4x4 float32 matrices `a` (`rsi`) and `b` (`rdx`) into disjoint `dst` (`rdi`), returning `dst` in `rax`.

## arm64

Multiplies two 16-byte-aligned column-major 4x4 float32 matrices `a * b` into `dst`, returning `dst`.
