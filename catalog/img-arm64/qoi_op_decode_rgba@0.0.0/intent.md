# qoi_op_decode_rgba@0.0.0

Decode one QOI opcode from `src[0..src_len)` (`0 <= src_len <= 4096`) given caller-owned 256-byte running hash table `index[0..256)` (`64 × RGBA8`) and packed previous pixel `prev_rgba` (`r | (g << 8) | (b << 16) | (a << 24)`). Supports all 6 QOI opcodes (`QOI_OP_RGB`, `QOI_OP_RGBA`, `QOI_OP_INDEX`, `QOI_OP_DIFF`, `QOI_OP_LUMA`, `QOI_OP_RUN`), updates `index[hash(px)]` per the QOI specification, and returns `(run << 40) | (consumed << 32) | rgba_u32` (`run` in `1..62`, `consumed` in `1..5`), or `UINT64_MAX` (`0xffffffffffffffff`) on truncated `src`.
