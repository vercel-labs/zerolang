# img/write_png_stream@0.0.0 — x86_64 convention

- Entry: `rdi = state[32]`, `rsi = rgb_row[3*W]`, `rdx = out_buf[43+3*W]`, `ecx = mode (0|1|2)`, `r8d = width (1..16384)`, `r9d = height (1..16384)`.
- Return: `rax = bytes written into out_buf` (`43`, `6 + 3*width`, or `20`).
- Profile: `zerolang-func-v2` (pure integer x86-64, no SSE, no `bswap`), 16 stack bytes, 0 rodata.
