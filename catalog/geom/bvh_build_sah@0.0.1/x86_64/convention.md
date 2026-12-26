# geom/bvh_build_sah@0.0.1 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 1490 bytes, no `rodata.bin`.
- Inputs: `rdi` (`tris`, `n_tris * 48` B readwrite), `esi` (`n_tris`, `0..65535`), `rdx` (`nodes_out`, `2 * n_tris * 32` B write), `rcx` (`scratch`, 2048 B readwrite).
- Returns: `eax` (`n_nodes` written).
- Clobbers: `rax`, `rsi`, `r8`..`r11`, `xmm0`..`xmm15`, `flags`.
- Stack: 144 bytes.
