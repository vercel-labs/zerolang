# geom/bvh_traverse@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 682 bytes, no `rodata.bin`.
- Inputs: `rdi` (`bvh2_node_v1[]`), `rsi` (`ray_v1`, 48 B), `rdx` (`hit_v1`, 32 B out), `rcx` (`tri_edge_v1[]`), `r8` (`stack_buf`, 256 B scratch), `xmm0` (`tmax` as `f32`).
- Returns: `eax` (`1` on hit, `0` on miss).
- Clobbers: `rax`, `r9`..`r11`, `xmm0`..`xmm15`, `flags`.
- Stack: 32 bytes.
