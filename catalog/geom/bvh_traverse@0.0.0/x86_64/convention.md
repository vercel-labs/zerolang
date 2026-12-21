# geom/bvh_traverse@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 837 bytes, no `rodata.bin`.
- Inputs: `rdi` (`bvh_nodes`: `2 * n_tris` 32-byte `bvh2_node_v1` entries, `n_tris * 64` B read), `rsi` (`ray3_v1`: 48 B), `rdx` (`hit3_v1`: 32 B write), `rcx` (`tris`: `n_tris` 48-byte `tri_pre_v1` entries, `n_tris * 48` B read), `r8` (`stack_buf`: 256 B u32[64] scratch), `r9d` (`n_tris`, `0..65535`), `xmm0` (`tmax` `f32`).
- Bounds checks: rejects `n_tris == 0` or `n_tris > 65535`, bounds-checks every popped node index and child pair against `2 * n_tris`, bounds-checks every leaf range `[left_first, left_first + count)` against `n_tris` without wraparound, and caps total traversal work (nodes popped plus leaf triangles tested) at `4 * n_tris` to bound cyclic or overlapping corrupt trees linearly.
- Returns: `eax` (`0` miss, `1` hit).
- Clobbers: `rax`, `r9`..`r11`, `xmm0`..`xmm15`, `flags`.
- Stack: 48 bytes.
