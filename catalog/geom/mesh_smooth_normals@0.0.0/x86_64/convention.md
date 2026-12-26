# geom/mesh_smooth_normals@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 804 bytes, no `rodata.bin`.
- Inputs: `rdi` (`positions`, `n_verts * 12` B read), `rsi` (`indices`, `n_indices * 4` B read), `rdx` (`normals_out`, `n_verts * 12` B readwrite), `ecx` (`n_verts`, `0..1048576`), `r8d` (`n_indices`, `0..6291456`).
- Returns: `eax` (`0` on success, `1` if `n_indices % 3 != 0` or any vertex index `>= n_verts`).
- Clobbers: `rax`, `r9`..`r11`, `xmm0`..`xmm10`, `xmm12`..`xmm15`, `flags`.
- Stack: 16 bytes.
