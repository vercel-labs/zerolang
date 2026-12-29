# md/is_task_marker@0.0.0

## x86_64

Parse a GFM §5.3 task list item marker at the start of `[buf, buf + len)`: return `0` for `"[ ]"` (unchecked) or `1` for `"[x]"`/`"[X]"` (checked) when followed by ASCII whitespace (SP, HTAB, CR, or LF), else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = checked` (`-1 | 0 | 1`).
- Edge cases: `"[ ] todo"` -> `0`; `"[x] done"`, `"[X]\titem"`, `"[x]\n"` -> `1`; `"[x]"` (no whitespace), `"[x]foo"`, `"[o] a"`, `""` -> `-1`.

## arm64

Parse a GFM §5.3 task list item marker at the start of `[buf, buf + len)`: return `0` for `"[ ]"` (unchecked) or `1` for `"[x]"`/`"[X]"` (checked) when followed by ASCII whitespace (SP, HTAB, CR, or LF), else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = checked` (`-1 | 0 | 1`).
- Edge cases: `"[ ] todo"` -> `0`; `"[x] done"`, `"[X]\titem"`, `"[x]\n"` -> `1`; `"[x]"` (no whitespace), `"[x]foo"`, `"[o] a"`, `""` -> `-1`.
