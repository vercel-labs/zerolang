# math/mat4_mul@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 85 bytes, `rodata: null`.
- Inputs: `rdi` (`dst`, 64 B write), `rsi` (`a`, 64 B read), `rdx` (`b`, 64 B read).
- Returns: `rax` (`dst_out`, alias of `rdi`).
- Clobbers: `rax`, `rcx`, `xmm0`..`xmm6`, `flags`.
- Stack: 0 bytes.
