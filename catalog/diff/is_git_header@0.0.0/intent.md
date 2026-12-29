# diff/is_git_header@0.0.0

## x86_64

Return `1` if `[line, line + len)` begins with the Git diff file header prefix `"diff --git "` (11 bytes), else `0`.

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = is_hdr` (`0 | 1`).
- Edge cases: `"diff --git a/f b/f"` -> `1`; `"diff --git "` -> `1`; `"diff --git"` -> `0`; `"diff -u a b"` -> `0`; `""` -> `0`.

## arm64

Return `1` if `[line, line + len)` begins with the Git diff file header prefix `"diff --git "` (11 bytes), else `0`.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = is_hdr` (`0 | 1`).
- Edge cases: `"diff --git a/f b/f"` -> `1`; `"diff --git "` -> `1`; `"diff --git"` -> `0`; `"diff -u a b"` -> `0`; `""` -> `0`.
