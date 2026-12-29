# phys/grid_hash3d_cell

Uniform 3D spatial-grid broadphase cell quantization (`floor(p * inv_cell)`) and Teschner spatial hash bucket lookup (`((cx*P1)^(cy*P2)^(cz*P3)) & mask`). Pinned-FP Tier 0 (bit-for-bit across x86-64, AArch64, wasm32).
