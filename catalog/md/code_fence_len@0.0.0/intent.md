# md/code_fence_len@0.0.0

## x86_64

Return the opening code fence length (`>= 3`) for a CommonMark §4.5 fenced code block line (`0..3` leading spaces, then `>= 3` ``'`'`` or `'~'`; rejecting backtick fences whose info string contains ``'`'``), or `0` if invalid.

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = fence_len` (`0` or `3..len`).
- Edge cases: `"```ts"` -> `3`; `"  ~~~~"` -> `4`; `"~~~a`b"` -> `3`; `"```foo`bar"` (backtick in info string) -> `0`; `"``"` -> `0`; `"    ```"` (4 spaces) -> `0`.

## arm64

Return the opening code fence length (`>= 3`) for a CommonMark §4.5 fenced code block line (`0..3` leading spaces, then `>= 3` ``'`'`` or `'~'`; rejecting backtick fences whose info string contains ``'`'``), or `0` if invalid.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = fence_len` (`0` or `3..len`).
- Edge cases: `"```ts"` -> `3`; `"  ~~~~"` -> `4`; `"~~~a`b"` -> `3`; `"```foo`bar"` (backtick in info string) -> `0`; `"``"` -> `0`; `"    ```"` (4 spaces) -> `0`.
