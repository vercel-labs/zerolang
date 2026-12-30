# pb/sint32_zigzag_enc@0.0.0

Encode a signed 32-bit Protocol Buffers `sint32` integer `x` (passed as low 32 bits of `u32`/`i32`) using ZigZag encoding `((x << 1) ^ (x >>s 31))`, mapping `0->0, -1->1, 1->2, -2->3, ..., 0x7fffffff->0xfffffffe, -0x80000000->0xffffffff`.

Pure leaf, 0 stack bytes.
